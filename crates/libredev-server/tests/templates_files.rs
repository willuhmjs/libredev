//! Real-PostgreSQL integration tests for the template/file control plane
//! (spec 02 route map, spec 04 "Templates", golden path 23): content
//! addressed uploads with sha256 de-duplication, versions created from an
//! uploaded archive (or an embedded example) enqueueing a
//! `template_version_import` job in one transaction, the activation guards,
//! organization scoping, and the scope gate.
//!
//! The fixture mirrors `tests/workspaces_pg.rs`: a fresh migrated database,
//! an `InMemoryAuthStore` whose user id is shared with the seeded `users`
//! row, session tokens with full scope, and `AppState.db` wired so the
//! routes build their own [`SqlTemplateStore`] exactly as production does.
//!
//! Run with: `cargo test -p libredev-server --test templates_files`

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::authn::AuthService;
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, InMemoryAuthStore, NewToken, Role, TokenKind,
};
use libredev_server::authn::tokens::{self, TokenHasher};
use libredev_server::templates::{DOCKER_LOCAL_ID, MULTIPART_FIELD, templates_routes};
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const BOUNDARY: &str = "----templatesFilesBoundary";

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    app: Router,
    /// Session token (full scope) for the org-A member.
    session: String,
    /// Session token (full scope) for the org-B outsider.
    outsider_session: String,
    /// PAT carrying only `template:manage`.
    manage_pat: String,
    /// PAT with no scopes at all.
    bare_pat: String,
    token_hasher: TokenHasher,
    auth_store: Arc<InMemoryAuthStore>,
    config: libredev_config::Deployment,
    #[allow(dead_code)]
    member_id: Uuid,
    org_a: Uuid,
    org_b: Uuid,
}

impl Fixture {
    /// Boot one database and one router. `member_role` selects the seeded
    /// member's platform role (Owner bypasses organization membership).
    async fn start(tag: &str, member_role: Role) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = PgPoolOptions::new()
            .max_connections(12)
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        let config = libredev_config::Deployment {
            access_url: Some(url::Url::parse("http://control.test/").expect("access url")),
            ..libredev_config::Deployment::default()
        };

        let auth_store = Arc::new(InMemoryAuthStore::new());
        let token_hasher = TokenHasher::test_default();
        let service = AuthService::with_hashers(
            auth_store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            token_hasher.clone(),
        );

        // The org-A member; the database row keeps the same id as the authn
        // record so membership joins line up (see tests/workspaces_pg.rs).
        let member = auth_store
            .create_user("ada@example.com", "ada", "not-a-password-hash", member_role)
            .await
            .expect("create member");
        let issued = service
            .issue_session(&member, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");

        // A second user in org B only: everything in org A must be hidden.
        let outsider = auth_store
            .create_user(
                "bob@example.com",
                "bob",
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("create outsider");
        let outsider_session = service
            .issue_session(&outsider, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue outsider session")
            .token;

        let org_a = Uuid::now_v7();
        let org_b = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO organizations (id, name, display_name, is_default) \
             VALUES ($1, 'alpha', 'Alpha', TRUE), ($2, 'beta', 'Beta', FALSE)",
        )
        .bind(org_a)
        .bind(org_b)
        .execute(&pool)
        .await
        .expect("seed organizations");
        sqlx::query(
            "INSERT INTO users (id, username, email, status) \
             VALUES ($1, 'ada', 'ada@example.com', 'active'), ($2, 'bob', 'bob@example.com', 'active')",
        )
        .bind(member.id)
        .bind(outsider.id)
        .execute(&pool)
        .await
        .expect("seed users");
        sqlx::query(
            "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2), ($3, $4)",
        )
        .bind(member.id)
        .bind(org_a)
        .bind(outsider.id)
        .bind(org_b)
        .execute(&pool)
        .await
        .expect("seed memberships");

        let manage_pat = Self::mint_pat(
            &auth_store,
            &token_hasher,
            member.id,
            vec!["template:manage".to_owned()],
        )
        .await;
        let bare_pat = Self::mint_pat(&auth_store, &token_hasher, member.id, vec![]).await;

        let mut state = AppState::new(config.clone());
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                templates_routes().layer(AddExtensionLayer::new(service)),
            )
            .with_state(state);

        Some(Self {
            pg,
            fresh,
            pool,
            app,
            session: issued.token,
            outsider_session,
            manage_pat,
            bare_pat,
            token_hasher,
            auth_store,
            config,
            member_id: member.id,
            org_a,
            org_b,
        })
    }

    async fn mint_pat(
        store: &Arc<InMemoryAuthStore>,
        hasher: &TokenHasher,
        user_id: Uuid,
        scopes: Vec<String>,
    ) -> String {
        let (id, secret, raw) = tokens::mint("pat").expect("mint pat");
        let hashed_secret = hasher.hash_secret(&secret).expect("hash secret");
        store
            .create_token(
                &id,
                NewToken {
                    user_id,
                    kind: TokenKind::Pat,
                    hashed_secret,
                    scopes,
                    name: "templates-it".to_owned(),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(3600),
                    auth_method: AuthMethod::Password,
                    amr: Amr::PWD,
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("store pat");
        raw
    }

    async fn finish(self) {
        let Self {
            pg, fresh, pool, ..
        } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
        drop(pg);
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("x-request-id", "it-request");
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        if let Some(content_type) = content_type {
            builder = builder.header("content-type", content_type);
        }
        let response = self
            .app
            .clone()
            .oneshot(builder.body(Body::from(body)).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body");
        let json = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, json)
    }

    /// The envelope's per-field validation detail for `field`, if present.
    fn validation<'a>(body: &'a Value, field: &str) -> Option<&'a str> {
        body["validations"]
            .as_array()?
            .iter()
            .find(|entry| entry["field"] == field)
            .and_then(|entry| entry["detail"].as_str())
    }

    async fn ok(&self, method: &str, path: &str, body: Option<Value>) -> Value {
        let (status, json) = self
            .send(
                method,
                path,
                Some(&self.session),
                body.as_ref().map(|_| "application/json"),
                body.map_or_else(Vec::new, |value| value.to_string().into_bytes()),
            )
            .await;
        assert!(status.is_success(), "{method} {path} -> {status}: {json}");
        json
    }

    async fn upload(&self, content: &[u8]) -> (StatusCode, Value) {
        self.send(
            "POST",
            "/api/v1/files",
            Some(&self.session),
            Some(&format!("multipart/form-data; boundary={BOUNDARY}")),
            multipart_body(Some(MULTIPART_FIELD), content),
        )
        .await
    }

    async fn upload_ok(&self, content: &[u8]) -> Value {
        let (status, json) = self.upload(content).await;
        assert!(
            status == StatusCode::CREATED || status == StatusCode::OK,
            "upload: {status} {json}"
        );
        json
    }

    async fn create_template(&self, body: Value) -> Value {
        self.ok("POST", "/api/v1/templates", Some(body)).await
    }

    async fn create_version(&self, template_id: &str, body: Value) -> (StatusCode, Value) {
        self.send(
            "POST",
            &format!("/api/v1/templates/{template_id}/versions"),
            Some(&self.session),
            Some("application/json"),
            body.to_string().into_bytes(),
        )
        .await
    }

    async fn create_version_ok(&self, template_id: &str, body: Value) -> Value {
        let (status, json) = self.create_version(template_id, body).await;
        assert_eq!(status, StatusCode::CREATED, "version: {json}");
        json
    }

    async fn activate(&self, template_id: &str, version_id: &str) -> (StatusCode, Value) {
        self.send(
            "PUT",
            &format!("/api/v1/templates/{template_id}/versions/active"),
            Some(&self.session),
            Some("application/json"),
            json!({ "version_id": version_id }).to_string().into_bytes(),
        )
        .await
    }

    /// Terminalize the import job behind a version the way the provisionerd
    /// store does (`status` is a generated column over the timestamps).
    async fn complete_job_for_version(&self, version_id: &str) {
        let updated = sqlx::query(
            "UPDATE provisioner_jobs SET started_at = now(), completed_at = now() \
             WHERE id = (SELECT import_job_id FROM template_versions WHERE id = $1)",
        )
        .bind(Uuid::parse_str(version_id).expect("version uuid"))
        .execute(&self.pool)
        .await
        .expect("complete job")
        .rows_affected();
        assert_eq!(updated, 1, "job for version {version_id}");
    }

    async fn archive_version_row(&self, version_id: &str) {
        sqlx::query("UPDATE template_versions SET archived = TRUE WHERE id = $1")
            .bind(Uuid::parse_str(version_id).expect("version uuid"))
            .execute(&self.pool)
            .await
            .expect("archive version row");
    }

    /// The job row correlated through the input envelope's version id.
    async fn job_for_version(&self, version_id: &str) -> sqlx::postgres::PgRow {
        sqlx::query(
            "SELECT job_type::text AS job_type, provisioner::text AS provisioner, status::text AS status, \
                    input, tags, octet_length(payload) AS payload_len, \
                    octet_length(template_source_archive) AS archive_len \
             FROM provisioner_jobs WHERE input->>'template_version_id' = $1",
        )
        .bind(version_id)
        .fetch_one(&self.pool)
        .await
        .expect("import job row")
    }
}

fn multipart_body(field: Option<&str>, content: &[u8]) -> Vec<u8> {
    let field = field.unwrap_or(MULTIPART_FIELD);
    let mut body = Vec::new();
    body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
    body.extend_from_slice(
        format!(
            "Content-Disposition: form-data; name=\"{field}\"; filename=\"template.tar\"\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(content);
    body.extend_from_slice(b"\r\n");
    body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    body
}

/// Raw (uncompressed) tar from `(path, content)` pairs.
fn tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (path, content) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        builder
            .append_data(&mut header, path, *content)
            .expect("append entry");
    }
    builder.into_inner().expect("finish tar")
}

/// gzip of arbitrary bytes.
fn gzip(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).expect("gzip write");
    encoder.finish().expect("gzip finish")
}

/// The golden-path starter shape: root manifest, one `.tf` file, a readme.
fn starter_archive() -> Vec<u8> {
    tar(&[
        ("libredev.yaml", b"version: 1\n"),
        ("main.tf", b"resource \"libredev_agent\" \"a\" {}\n"),
        ("README.md", b"# Golden\n"),
    ])
}

//
// TPL-01: uploads are content addressed; duplicates resolve to the stored
// row, and shape violations are rejected before storage.
//

#[tokio::test]
async fn file_upload_is_content_addressed() {
    let Some(fixture) = Fixture::start("tpl_files", Role::Member).await else {
        return;
    };

    let archive = starter_archive();
    let first = fixture.upload(&archive).await;
    assert_eq!(first.0, StatusCode::CREATED, "upload: {:?}", first.1);
    let id = first.1["id"].as_str().expect("id").to_owned();
    let hash = first.1["hash"].as_str().expect("hash").to_owned();
    assert_eq!(hash.len(), 64, "sha256 hex: {hash}");
    assert!(id.len() > 8);

    let second = fixture.upload(&archive).await;
    assert_eq!(second.0, StatusCode::OK, "duplicate upload: {:?}", second.1);
    assert_eq!(second.1["id"], first.1["id"]);
    assert_eq!(second.1["hash"], first.1["hash"]);

    // Different bytes are a different row.
    let other = fixture.upload(b"distinct bytes").await;
    assert_eq!(other.0, StatusCode::CREATED);
    assert_ne!(other.1["id"], first.1["id"]);

    // gzip bytes are ordinary distinct content.
    let gz = fixture.upload(&gzip(&archive)).await;
    assert_eq!(gz.0, StatusCode::CREATED);

    // Missing the `file` field, an empty part, and a non-multipart request
    // all fail validation without touching storage.
    let (status, body) = fixture
        .send(
            "POST",
            "/api/v1/files",
            Some(&fixture.session),
            Some(&format!("multipart/form-data; boundary={BOUNDARY}")),
            multipart_body(Some("attachment"), b"x"),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "wrong field: {body}");
    assert!(
        Fixture::validation(&body, "file").is_some(),
        "field detail: {body}"
    );

    let (status, body) = fixture.upload(b"").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "empty: {body}");
    assert!(
        Fixture::validation(&body, "file").is_some(),
        "field detail: {body}"
    );

    let (status, body) = fixture
        .send(
            "POST",
            "/api/v1/files",
            Some(&fixture.session),
            Some("application/octet-stream"),
            b"raw bytes".to_vec(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "not multipart: {body}");

    // The database holds one row per distinct hash with the sha256 hex.
    let stored: String = sqlx::query_scalar("SELECT hash::text FROM files WHERE id = $1")
        .bind(id.parse::<Uuid>().expect("file id is a uuid"))
        .fetch_one(&fixture.pool)
        .await
        .expect("file row");
    assert_eq!(stored.trim(), hash);

    fixture.finish().await;
}

//
// TPL-02: creating a version from an uploaded file stores the version,
// links the source file, and enqueues the import job atomically with the
// prost payload, copied archive bytes, and correlation input.
//

#[tokio::test]
async fn version_creation_enqueues_the_import_job() {
    let Some(fixture) = Fixture::start("tpl_version", Role::Member).await else {
        return;
    };

    let archive = starter_archive();
    let file = fixture.upload_ok(&archive).await;
    let template = fixture.create_template(json!({ "name": "golden" })).await;
    assert_eq!(template["provisioner"], "terraform");
    assert!(template["active_version_id"].is_null());
    let template_id = template["id"].as_str().expect("id").to_owned();

    let version = fixture
        .create_version_ok(
            &template_id,
            json!({
                "file_id": file["id"],
                "name": "v1",
                "message": "initial",
                "parameter_values": { "image": "alpine" },
            }),
        )
        .await;
    let version_id = version["id"].as_str().expect("id").to_owned();
    assert_eq!(version["name"], "v1");
    assert_eq!(version["job_status"], "pending");
    assert_eq!(
        version["readme"], "# Golden\n",
        "readme captured at validation"
    );
    assert_eq!(version["source_file_id"], file["id"]);

    let job = fixture.job_for_version(&version_id).await;
    assert_eq!(job.get::<String, _>("job_type"), "template_version_import");
    assert_eq!(job.get::<String, _>("provisioner"), "terraform");
    assert_eq!(job.get::<String, _>("status"), "pending");
    assert!(job.get::<i32, _>("payload_len") > 0, "prost payload stored");
    assert_eq!(
        job.get::<i32, _>("archive_len"),
        i32::try_from(archive.len()).expect("len"),
        "archive bytes copied into the job for claim"
    );
    let input: Value = job.get("input");
    assert_eq!(input["template_version_id"], version_id);
    assert_eq!(input["template_id"], template_id);
    assert_eq!(input["organization_id"], fixture.org_a.to_string());
    assert_eq!(input["provisioner"], "terraform");
    assert_eq!(input["parameter_values"][0]["name"], "image");
    let tags: Value = job.get("tags");
    assert_eq!(tags, json!({}));

    // The version row keeps the durable content-addressed link (0005).
    let source_file_id: Option<String> =
        sqlx::query_scalar("SELECT source_file_id::text FROM template_versions WHERE id = $1")
            .bind(Uuid::parse_str(&version_id).expect("version uuid"))
            .fetch_one(&fixture.pool)
            .await
            .expect("version row");
    assert_eq!(source_file_id.as_deref(), file["id"].as_str());

    // List and single read agree, joining the live job status.
    let list = fixture
        .ok(
            "GET",
            &format!("/api/v1/templates/{template_id}/versions"),
            None,
        )
        .await;
    assert_eq!(list["total"], 1);
    assert_eq!(list["items"][0]["id"], version_id);
    assert_eq!(list["items"][0]["job_status"], "pending");
    let single = fixture
        .ok(
            "GET",
            &format!("/api/v1/templates/{template_id}/versions/{version_id}"),
            None,
        )
        .await;
    assert_eq!(single["import_job_id"], version["import_job_id"]);

    // The flat canonical read (spec 02) returns the same body.
    let flat = fixture
        .ok("GET", &format!("/api/v1/versions/{version_id}"), None)
        .await;
    assert_eq!(flat, single);

    fixture.finish().await;
}

//
// TPL-03: archive policy is enforced when a version is created (uploads
// store any bytes; the version request validates them).
//

/// One ustar entry crafted byte-for-byte. The `tar` builder validates
/// entry paths itself and refuses absolute or `..` names at construction,
/// so archives from other tools can still contain them; that is the input
/// the server-side validator must defend against.
fn raw_ustar_entry(path: &str, data: &[u8]) -> Vec<u8> {
    let name = path.as_bytes();
    assert!(name.len() < 100, "name fits the ustar name field");
    let mut header = [b' '; 512];
    header[..name.len()].copy_from_slice(name);
    let mut field = |range: std::ops::Range<usize>, value: u64| {
        let width = range.end - range.start - 1;
        let text = format!("{value:0width$o}\0");
        header[range.clone()].copy_from_slice(text.as_bytes());
    };
    field(100..108, 0o644); // mode
    field(108..116, 0); // uid
    field(116..124, 0); // gid
    field(124..136, data.len() as u64); // size
    field(136..148, 0); // mtime
    header[156] = b'0'; // regular file
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    // The checksum sums the header with the checksum field as spaces.
    let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut entry = header.to_vec();
    entry.extend_from_slice(data);
    let pad = (512 - data.len() % 512) % 512;
    entry.extend(std::iter::repeat_n(0, pad));
    entry
}

fn raw_tar_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (path, data) in entries {
        bytes.extend_from_slice(&raw_ustar_entry(path, data));
    }
    bytes.extend_from_slice(&[0; 1024]);
    bytes
}

#[tokio::test]
async fn version_creation_validates_archive_shape() {
    let Some(fixture) = Fixture::start("tpl_validation", Role::Member).await else {
        return;
    };
    let template = fixture.create_template(json!({ "name": "strict" })).await;
    let template_id = template["id"].as_str().expect("id").to_owned();

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("not an archive", b"just some bytes, not tar".to_vec()),
        ("root escape", raw_tar_bytes(&[("../escape.tf", b"x")])),
        ("absolute path", raw_tar_bytes(&[("/etc/passwd.tf", b"x")])),
        ("symlink", {
            let mut builder = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o777);
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_link_name("/etc/passwd").expect("link name");
            header.set_cksum();
            builder
                .append_data(&mut header, "link.tf", &b""[..])
                .expect("append");
            builder.into_inner().expect("finish tar")
        }),
        ("disallowed extension", {
            tar(&[("payload.exe", &b"MZ"[..]), ("main.tf", b"\n")])
        }),
        ("two root manifests", {
            // A duplicate manifest entry: tar permits it, the validator must
            // not silently pick one.
            tar(&[("libredev.yaml", b"a: 1\n"), ("libredev.yaml", b"b: 2\n")])
        }),
    ];
    for (label, bytes) in cases {
        let file = fixture.upload_ok(&bytes).await;
        let (status, body) = fixture
            .create_version(
                &template_id,
                json!({ "file_id": file["id"], "name": format!("v-{}", label.len()) }),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {body}");
        assert!(
            Fixture::validation(&body, "archive").is_some(),
            "{label}: expected a validation on `archive`: {body}"
        );
        assert!(body["request_id"].is_string(), "error envelope: {body}");
    }

    // A gzipped valid archive is accepted.
    let gzipped = gzip(&starter_archive());
    let file = fixture.upload_ok(&gzipped).await;
    let version = fixture
        .create_version_ok(
            &template_id,
            json!({ "file_id": file["id"], "name": "gzip-v1" }),
        )
        .await;
    assert_eq!(
        version["readme"], "# Golden\n",
        "gzip inflates before validation"
    );

    // A tar with only ignored files has no retained entries; validation
    // passes (the import itself is a no-op), proving the ignore list skips
    // silently instead of failing the allowlist.
    let ignored = tar(&[(".git/config", b"[core]\n")]);
    let file = fixture.upload_ok(&ignored).await;
    let (status, body) = fixture
        .create_version(&template_id, json!({ "file_id": file["id"] }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "ignored-only archive: {body}");
    assert_eq!(body["name"], "auto-1");

    fixture.finish().await;
}

//
// TPL-04: activation only accepts succeeded, unarchived versions of the
// same template; the SQL guard is race-safe.
//

#[tokio::test]
async fn activation_follows_the_version_lifecycle() {
    let Some(fixture) = Fixture::start("tpl_activation", Role::Member).await else {
        return;
    };
    let file = fixture.upload_ok(&starter_archive()).await;
    let template = fixture.create_template(json!({ "name": "cycle" })).await;
    let template_id = template["id"].as_str().expect("id").to_owned();
    let other = fixture.create_template(json!({ "name": "other" })).await;
    let other_id = other["id"].as_str().expect("id").to_owned();

    let version = fixture
        .create_version_ok(&template_id, json!({ "file_id": file["id"], "name": "v1" }))
        .await;
    let version_id = version["id"].as_str().expect("id").to_owned();

    // Pending import: conflict.
    let (status, body) = fixture.activate(&template_id, &version_id).await;
    assert_eq!(status, StatusCode::CONFLICT, "pending: {body}");
    assert!(body["message"].is_string());

    // Succeeded import: applies and returns the refreshed template.
    fixture.complete_job_for_version(&version_id).await;
    let (status, active) = fixture.activate(&template_id, &version_id).await;
    assert_eq!(status, StatusCode::OK, "activate: {active}");
    assert_eq!(active["active_version_id"], version_id);

    // Archived: refused even after success.
    fixture.archive_version_row(&version_id).await;
    let (status, _) = fixture.activate(&template_id, &version_id).await;
    assert_eq!(status, StatusCode::CONFLICT, "archived must not activate");

    // A version of another template is hidden (404, existence-hiding).
    let foreign = fixture
        .create_version_ok(&other_id, json!({ "file_id": file["id"], "name": "v1" }))
        .await;
    let (status, _) = fixture
        .activate(&template_id, foreign["id"].as_str().expect("id"))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "cross-template version");

    // Unknown version ids are hidden too.
    let (status, _) = fixture
        .activate(&template_id, &Uuid::now_v7().to_string())
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    fixture.finish().await;
}

//
// TPL-05: version naming rules and request validation.
//

#[tokio::test]
async fn version_naming_and_request_validation() {
    let Some(fixture) = Fixture::start("tpl_naming", Role::Member).await else {
        return;
    };
    let file = fixture.upload_ok(&starter_archive()).await;
    let template = fixture.create_template(json!({ "name": "named" })).await;
    let template_id = template["id"].as_str().expect("id").to_owned();

    let first = fixture
        .create_version_ok(&template_id, json!({ "file_id": file["id"] }))
        .await;
    assert_eq!(first["name"], "auto-1");
    let second = fixture
        .create_version_ok(&template_id, json!({ "file_id": file["id"] }))
        .await;
    assert_eq!(second["name"], "auto-2");

    // Explicit tags (uppercase and dots allowed for versions).
    let tagged = fixture
        .create_version_ok(
            &template_id,
            json!({ "file_id": file["id"], "name": "v1.2.0-RC1" }),
        )
        .await;
    assert_eq!(tagged["name"], "v1.2.0-RC1");

    // Duplicate names conflict (backed by UNIQUE (template_id, name)).
    let (status, body) = fixture
        .create_version(
            &template_id,
            json!({ "file_id": file["id"], "name": "v1.2.0-RC1" }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "duplicate name: {body}");
    assert_eq!(body["code"], "CONFLICT", "envelope code: {body}");

    // Body validation matrix.
    let (status, body) = fixture
        .create_version(
            &template_id,
            json!({ "file_id": file["id"], "name": "Bad Name" }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "bad name: {body}");
    assert!(
        Fixture::validation(&body, "name").is_some(),
        "field detail: {body}"
    );

    let (status, body) = fixture.create_version(&template_id, json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "no source: {body}");
    assert!(
        Fixture::validation(&body, "file_id").is_some(),
        "field detail: {body}"
    );

    let (status, body) = fixture
        .create_version(
            &template_id,
            json!({ "file_id": file["id"], "example_id": DOCKER_LOCAL_ID }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "both sources: {body}");

    // Unknown file ids hide existence; malformed ids hide too.
    let (status, _) = fixture
        .create_version(
            &template_id,
            json!({ "file_id": Uuid::now_v7().to_string() }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = fixture
        .create_version(&template_id, json!({ "file_id": "not-a-uuid" }))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Malformed JSON and unknown fields are 400 (deny_unknown_fields).
    let (status, _) = fixture
        .send(
            "POST",
            &format!("/api/v1/templates/{template_id}/versions"),
            Some(&fixture.session),
            Some("application/json"),
            b"{".to_vec(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = fixture
        .create_version(
            &template_id,
            json!({ "file_id": file["id"], "surprise": true }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "unknown field");

    fixture.finish().await;
}

//
// TPL-06: organization scoping hides existence; the Owner role bypasses
// membership; writes require the template:manage scope.
//

#[tokio::test]
async fn organization_scope_and_role_boundaries() {
    let Some(fixture) = Fixture::start("tpl_scope", Role::Member).await else {
        return;
    };
    let template = fixture
        .create_template(json!({ "name": "classified" }))
        .await;
    let template_id = template["id"].as_str().expect("id").to_owned();

    // The member sees their organization's template and lists it.
    let (status, _) = fixture
        .send(
            "GET",
            &format!("/api/v1/templates/{template_id}"),
            Some(&fixture.session),
            None,
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // The member's own list shows the template.
    let (status, list) = fixture
        .send(
            "GET",
            "/api/v1/templates",
            Some(&fixture.session),
            None,
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["total"], 1, "member sees their org's template");

    // A version of that template exists for the flat-read checks below.
    let version = fixture
        .create_version_ok(&template_id, json!({ "example_id": DOCKER_LOCAL_ID }))
        .await;
    let version_id = version["id"].as_str().expect("id").to_owned();
    let (status, _) = fixture
        .send(
            "GET",
            &format!("/api/v1/versions/{version_id}"),
            Some(&fixture.session),
            None,
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "member flat version read");

    // The org-B outsider: existence hidden on reads and lists, forbidden
    // writes into org A, allowed writes into their own organization.
    let (status, _) = fixture
        .send(
            "GET",
            &format!("/api/v1/templates/{template_id}"),
            Some(&fixture.outsider_session),
            None,
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "foreign template hidden");
    let (status, body) = fixture
        .send(
            "GET",
            &format!("/api/v1/versions/{version_id}"),
            Some(&fixture.outsider_session),
            None,
            Vec::new(),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "flat version read hidden with its template: {body}"
    );
    let (status, list) = fixture
        .send(
            "GET",
            "/api/v1/templates",
            Some(&fixture.outsider_session),
            None,
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["total"], 0, "foreign member lists nothing");
    let (status, _) = fixture
        .send(
            "POST",
            &format!("/api/v1/templates/{template_id}/versions"),
            Some(&fixture.outsider_session),
            Some("application/json"),
            json!({ "example_id": DOCKER_LOCAL_ID })
                .to_string()
                .into_bytes(),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "foreign write hidden");
    let (status, body) = fixture
        .send(
            "POST",
            "/api/v1/templates",
            Some(&fixture.outsider_session),
            Some("application/json"),
            json!({ "name": "into-alpha" }).to_string().into_bytes(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no org A membership: {body}");
    let (status, created) = fixture
        .send(
            "POST",
            "/api/v1/templates",
            Some(&fixture.outsider_session),
            Some("application/json"),
            json!({ "name": "into-beta", "organization_name": "beta" })
                .to_string()
                .into_bytes(),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "own-organization write: {created}"
    );

    // Scope gate: a bare PAT (no scopes) authenticates but cannot write.
    let (status, body) = fixture
        .send(
            "POST",
            "/api/v1/templates",
            Some(&fixture.bare_pat),
            Some("application/json"),
            json!({ "name": "no-scope" }).to_string().into_bytes(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "unscoped write: {body}");

    // Reads do not require the manage scope.
    let (status, _) = fixture
        .send(
            "GET",
            "/api/v1/templates",
            Some(&fixture.bare_pat),
            None,
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // The manage-scoped PAT writes.
    let (status, created) = fixture
        .send(
            "POST",
            "/api/v1/templates",
            Some(&fixture.manage_pat),
            Some("application/json"),
            json!({ "name": "scoped-write" }).to_string().into_bytes(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "scoped write: {created}");

    // Unknown tokens are unauthenticated.
    let (status, _) = fixture
        .send(
            "GET",
            "/api/v1/templates",
            Some("ldv_pat_000000000000_0000000000000000000000000000000000000000000000000000"),
            None,
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    fixture.finish().await;
}

#[tokio::test]
async fn owner_role_bypasses_organization_membership() {
    let Some(fixture) = Fixture::start("tpl_owner", Role::Owner).await else {
        return;
    };
    // The Owner is a member of org A in this fixture; target org B instead.
    let created = fixture
        .create_template(json!({ "name": "in-beta", "organization_name": "beta" }))
        .await;
    assert_eq!(created["organization_id"], fixture.org_b.to_string());

    // Site visibility: the Owner lists templates across organizations.
    let list = fixture.ok("GET", "/api/v1/templates", None).await;
    let names: Vec<&str> = list["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["name"].as_str().expect("name"))
        .collect();
    assert!(names.contains(&"in-beta"), "site listing: {names:?}");

    fixture.finish().await;
}

//
// TPL-07: listing filters, hidden ids, and the honest 503 without a pool.
//

#[tokio::test]
async fn template_listing_filtering_and_degradation() {
    let Some(fixture) = Fixture::start("tpl_listing", Role::Member).await else {
        return;
    };
    fixture
        .create_template(json!({ "name": "alpha", "description": "first" }))
        .await;
    fixture.create_template(json!({ "name": "beta" })).await;

    let list = fixture.ok("GET", "/api/v1/templates", None).await;
    assert_eq!(list["total"], 2);
    let names: Vec<&str> = list["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["name"].as_str().expect("name"))
        .collect();
    assert_eq!(names, vec!["alpha", "beta"], "stable lower-name order");

    // Organization filter by name and by id; foreign organizations hide.
    let filtered = fixture
        .ok(
            "GET",
            &format!("/api/v1/templates?organization={}", fixture.org_a),
            None,
        )
        .await;
    assert_eq!(filtered["total"], 2);
    let filtered = fixture
        .ok("GET", "/api/v1/templates?organization=alpha", None)
        .await;
    assert_eq!(filtered["total"], 2, "filter by organization name");
    let (status, _) = fixture
        .send(
            "GET",
            &format!("/api/v1/templates?organization={}", fixture.org_b),
            Some(&fixture.session),
            None,
            Vec::new(),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "foreign organization filter hides"
    );

    // Template names are lowercase-only, so "ALPHA" never reaches the
    // collision check: the grammar gate refuses it first.
    let (status, body) = fixture
        .send(
            "POST",
            "/api/v1/templates",
            Some(&fixture.session),
            Some("application/json"),
            json!({ "name": "ALPHA" }).to_string().into_bytes(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "uppercase name: {body}");

    // Template name collisions conflict per organization.
    let (status, body) = fixture
        .create_template_inline(json!({ "name": "alpha" }))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "duplicate name: {body}");

    // Invalid template names and provisioners are validation failures.
    let (status, body) = fixture
        .create_template_inline(json!({ "name": "Bad Name" }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "bad name: {body}");
    let (status, body) = fixture
        .create_template_inline(json!({ "name": "ok", "provisioner": "pulumi" }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "bad provisioner: {body}");

    // Path segments that are not UUIDs are indistinguishable from missing.
    let (status, _) = fixture
        .send(
            "GET",
            "/api/v1/templates/not-a-uuid",
            Some(&fixture.session),
            None,
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Without a database the routes answer 503, not a panic or fake data.
    let no_db_state = AppState::new(fixture.config.clone());
    let service = AuthService::with_hashers(
        fixture.auth_store.clone(),
        &fixture.config,
        PasswordHasher::new(Argon2Params::test_default()),
        fixture.token_hasher.clone(),
    );
    let degraded = Router::new()
        .nest(
            "/api/v1",
            templates_routes().layer(AddExtensionLayer::new(service)),
        )
        .with_state(no_db_state);
    let response = degraded
        .oneshot(
            Request::get("/api/v1/templates")
                .header("authorization", format!("Bearer {}", fixture.session))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    fixture.finish().await;
}

impl Fixture {
    async fn create_template_inline(&self, body: Value) -> (StatusCode, Value) {
        self.send(
            "POST",
            "/api/v1/templates",
            Some(&self.session),
            Some("application/json"),
            body.to_string().into_bytes(),
        )
        .await
    }
}

//
// TPL-08: embedded starters are listed, downloadable, and pushable into a
// version through `example_id`.
//

#[tokio::test]
async fn embedded_examples_are_listed_and_pushable() {
    let Some(fixture) = Fixture::start("tpl_examples", Role::Member).await else {
        return;
    };

    let list = fixture.ok("GET", "/api/v1/templates/examples", None).await;
    assert!(list["total"].as_i64().expect("total") >= 1);
    let starter = list["examples"]
        .as_array()
        .expect("examples")
        .iter()
        .find(|example| example["id"] == DOCKER_LOCAL_ID)
        .expect("docker-local starter");
    assert_eq!(starter["markdown"], "");
    assert_ne!(
        starter["tags"].as_array().expect("tags"),
        &Vec::<serde_json::Value>::new()
    );

    let (status, body) = fixture
        .send(
            "GET",
            &format!("/api/v1/templates/examples/{DOCKER_LOCAL_ID}/archive"),
            Some(&fixture.session),
            None,
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "starter archive: {body}");

    let (status, _) = fixture
        .send(
            "GET",
            "/api/v1/templates/examples/nope",
            Some(&fixture.session),
            None,
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Push the starter into a new template version; the bytes persist as a
    // files row so the version keeps the durable source link.
    let template = fixture
        .create_template(json!({ "name": "from-starter" }))
        .await;
    let template_id = template["id"].as_str().expect("id").to_owned();
    let version = fixture
        .create_version_ok(
            &template_id,
            json!({ "example_id": DOCKER_LOCAL_ID, "name": "starter-v1" }),
        )
        .await;
    let version_id = version["id"].as_str().expect("id").to_owned();
    assert_eq!(version["readme"], "", "starter has no embedded readme");

    let job = fixture.job_for_version(&version_id).await;
    assert!(
        job.get::<i32, _>("archive_len") > 0,
        "starter archive attached"
    );
    assert!(job.get::<i32, _>("payload_len") > 0);

    // Unknown starters are hidden.
    let (status, _) = fixture
        .create_version(&template_id, json!({ "example_id": "nope" }))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    fixture.finish().await;
}
