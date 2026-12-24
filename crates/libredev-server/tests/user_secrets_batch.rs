//! Focused real-Postgres tests for atomic user-secret batch import.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use libredev_crypto::envelope::Keyring;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    AppState, ServerOptions,
    authn::{
        AuthService, AuthStore, InMemoryAuthStore,
        store::{Amr, AuthMethod, Role},
    },
    secrets::{
        CreateVaultSecret, DeliveryPolicy, SecretAccess, SecretText, SecretsBudgets,
        SecretsService, VaultScope,
        batch::{self, BatchImportError, SecretImportEntry},
        http,
    },
    shutdown::NoopRegistry,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

struct Fixture {
    _pg: TestPg,
    _db: FreshDb,
    pool: PgPool,
    app: Router,
    organization: Uuid,
    other_organization: Uuid,
    owner: Uuid,
    other: Uuid,
    owner_token: String,
    other_token: String,
    secrets: Arc<SecretsService>,
}

async fn fixture(tag: &str) -> Option<Fixture> {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("postgres dependency failed: {error}"),
    };
    let db = pg.fresh_db(tag).await.expect("fresh database");
    let pool = db.pool().await.expect("pool");
    migrate(
        &pool,
        &bundled_migrations().expect("migrations"),
        MigrateDirection::Up,
    )
    .await
    .expect("migrate");

    let config = libredev_config::Deployment::default();
    let auth_store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_store(auth_store.clone(), &config);
    let owner_record = auth_store
        .create_user("owner@example.com", "owner", "unused", Role::Member)
        .await
        .expect("owner principal");
    let other_record = auth_store
        .create_user("other@example.com", "other", "unused", Role::Member)
        .await
        .expect("other principal");
    let owner_token = auth
        .issue_session(&owner_record, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("owner session")
        .token;
    let other_token = auth
        .issue_session(&other_record, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("other session")
        .token;

    let organization = Uuid::now_v7();
    let other_organization = Uuid::now_v7();
    for (id, name) in [
        (organization, "secret-batch-a"),
        (other_organization, "secret-batch-b"),
    ] {
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, $2)")
            .bind(id)
            .bind(name)
            .execute(&pool)
            .await
            .expect("organization");
    }
    for (user, username) in [(owner_record.id, "owner"), (other_record.id, "other")] {
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')",
        )
        .bind(user)
        .bind(username)
        .bind(format!("{username}@example.com"))
        .execute(&pool)
        .await
        .expect("database user");
    }
    // Both users share organization A, while only the other user belongs to
    // organization B. This distinguishes user RBAC from tenant membership.
    for (org, user) in [
        (organization, owner_record.id),
        (organization, other_record.id),
        (other_organization, other_record.id),
    ] {
        sqlx::query("INSERT INTO organization_members (organization_id, user_id) VALUES ($1, $2)")
            .bind(org)
            .bind(user)
            .execute(&pool)
            .await
            .expect("membership");
    }

    let secrets = Arc::new(SecretsService::new(
        pool.clone(),
        Keyring::new(1, [0x61; 32]),
        SecretsBudgets::default(),
        DeliveryPolicy::default(),
    ));
    let mut state = AppState::with_options(
        config,
        ServerOptions::default(),
        Some(pool.clone()),
        Arc::new(NoopRegistry),
    )
    .with_auth(auth.clone());
    state.secrets = Some(secrets.clone());
    let app = Router::new()
        .nest(
            "/api/v1",
            http::routes().layer(AddExtensionLayer::new(auth)),
        )
        .with_state(state);

    Some(Fixture {
        _pg: pg,
        _db: db,
        pool,
        app,
        organization,
        other_organization,
        owner: owner_record.id,
        other: other_record.id,
        owner_token,
        other_token,
        secrets,
    })
}

async fn request_raw(
    app: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = builder
        .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
        .expect("request");
    let response = app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, bytes.to_vec())
}

async fn request(
    app: &Router,
    method: Method,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, bytes) = request_raw(app, method, path, Some(token), body).await;
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, value)
}

fn batch_path(_fixture: &Fixture, user: &str, organization: Uuid) -> String {
    format!("/api/v1/users/{user}/secrets/batch?organization={organization}")
}

fn import_body(format: &str, content: impl Into<String>) -> Value {
    json!({"format": format, "content": content.into()})
}

async fn name_count(pool: &PgPool, organization: Uuid, name: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM vault_secrets WHERE organization_id = $1 AND name = $2 AND deleted_at IS NULL")
        .bind(organization)
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("name count")
}

async fn audit_counts(pool: &PgPool, organization: Uuid) -> (i64, i64) {
    let audits = sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE organization_id = $1")
        .bind(organization)
        .fetch_one(pool)
        .await
        .expect("audit count");
    let outbox =
        sqlx::query_scalar("SELECT count(*) FROM audit_export_outbox WHERE organization_id = $1")
            .bind(organization)
            .fetch_one(pool)
            .await
            .expect("outbox count");
    (audits, outbox)
}

async fn seed_existing(fixture: &Fixture, name: &str) {
    let access =
        SecretAccess::for_owner(fixture.owner, [fixture.organization].into_iter().collect());
    fixture
        .secrets
        .create_vault_secret(
            &access,
            CreateVaultSecret {
                organization_id: fixture.organization,
                name: name.to_owned(),
                description: String::new(),
                scope: VaultScope::Owner,
                owner_id: Some(fixture.owner),
                workspace_id: None,
                env_name: name.to_owned(),
                file_path: String::new(),
                enabled: true,
                value: SecretText::new("existing-plaintext"),
                expires_at: None,
            },
        )
        .await
        .expect("seed existing secret");
}

#[tokio::test]
async fn route_imports_atomically_and_records_audit_and_outbox_after_commit() {
    let Some(fixture) = fixture("user-secrets-batch-route").await else {
        return;
    };
    let path = batch_path(&fixture, "me", fixture.organization);
    let (status, created) = request(
        &fixture.app,
        Method::POST,
        &path,
        &fixture.owner_token,
        Some(import_body(
            "env",
            "FIRST=first-plaintext\nSECOND=second-plaintext\n",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created.as_array().map(Vec::len), Some(2));
    assert!(created.get(0).and_then(|row| row.get("value")).is_none());
    assert!(!created.to_string().contains("first-plaintext"));
    assert_eq!(
        name_count(&fixture.pool, fixture.organization, "FIRST").await,
        1
    );
    assert_eq!(
        name_count(&fixture.pool, fixture.organization, "SECOND").await,
        1
    );
    assert_eq!(
        audit_counts(&fixture.pool, fixture.organization).await,
        (2, 2)
    );
    let outbox_payload: String = sqlx::query_scalar(
        "SELECT payload::text FROM audit_export_outbox WHERE organization_id = $1 LIMIT 1",
    )
    .bind(fixture.organization)
    .fetch_one(&fixture.pool)
    .await
    .expect("outbox payload");
    assert!(!outbox_payload.contains("first-plaintext"));

    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT encrypted_value FROM vault_secrets WHERE organization_id = $1 AND name = 'FIRST'",
    )
    .bind(fixture.organization)
    .fetch_one(&fixture.pool)
    .await
    .expect("ciphertext");
    assert!(
        !stored
            .windows(b"first-plaintext".len())
            .any(|window| window == b"first-plaintext")
    );

    let (status, _) = request_raw(
        &fixture.app,
        Method::PUT,
        &path,
        Some(&fixture.owner_token),
        Some(import_body("env", "NO_WRITE=value")),
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    let (status, _) = request_raw(
        &fixture.app,
        Method::POST,
        &path,
        None,
        Some(import_body("env", "NO_WRITE=value")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        name_count(&fixture.pool, fixture.organization, "NO_WRITE").await,
        0
    );
}

#[tokio::test]
async fn validation_aggregation_duplicates_and_conflicts_leave_no_partial_writes() {
    let Some(fixture) = fixture("user-secrets-batch-rollback").await else {
        return;
    };
    let path = batch_path(&fixture, "me", fixture.organization);
    let (status, error) = request(
        &fixture.app,
        Method::POST,
        &path,
        &fixture.owner_token,
        Some(import_body(
            "env",
            "BAD NAME=\n-also-bad=value\nGOOD=value\n",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    let rendered = error.to_string();
    assert!(rendered.contains("secrets[0].name"), "{rendered}");
    assert!(rendered.contains("secrets[0].value"), "{rendered}");
    assert!(rendered.contains("secrets[1].name"), "{rendered}");
    assert_eq!(
        name_count(&fixture.pool, fixture.organization, "GOOD").await,
        0
    );
    assert_eq!(
        audit_counts(&fixture.pool, fixture.organization).await,
        (0, 0)
    );

    seed_existing(&fixture, "EXISTING").await;
    let before = audit_counts(&fixture.pool, fixture.organization).await;
    let (status, conflict) = request(
        &fixture.app,
        Method::POST,
        &path,
        &fixture.owner_token,
        Some(import_body(
            "env",
            "NEW_ONE=first\nEXISTING=second\nNEW_TWO=third\n",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert!(
        conflict.to_string().contains("secrets[1].name"),
        "{conflict}"
    );
    assert_eq!(
        name_count(&fixture.pool, fixture.organization, "NEW_ONE").await,
        0
    );
    assert_eq!(
        name_count(&fixture.pool, fixture.organization, "NEW_TWO").await,
        0
    );
    assert_eq!(
        name_count(&fixture.pool, fixture.organization, "EXISTING").await,
        1
    );
    assert_eq!(
        audit_counts(&fixture.pool, fixture.organization).await,
        before
    );

    let (status, duplicate) = request(
        &fixture.app,
        Method::POST,
        &path,
        &fixture.owner_token,
        Some(import_body("env", "DUP=a\nDUP=b\n")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{duplicate}");
    assert_eq!(
        name_count(&fixture.pool, fixture.organization, "DUP").await,
        0
    );
    assert_eq!(
        audit_counts(&fixture.pool, fixture.organization).await,
        before
    );
}

#[tokio::test]
async fn content_count_value_and_aggregate_size_limits_are_enforced() {
    let Some(fixture) = fixture("user-secrets-batch-bounds").await else {
        return;
    };
    let path = batch_path(&fixture, "me", fixture.organization);

    let too_many = (0..=batch::MAX_BATCH_SECRETS)
        .map(|index| format!("KEY_{index}=value"))
        .collect::<Vec<_>>()
        .join("\n");
    let (status, error) = request(
        &fixture.app,
        Method::POST,
        &path,
        &fixture.owner_token,
        Some(import_body("env", too_many)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");

    let oversized = format!("KEY={}", "a".repeat(batch::MAX_SECRETS_FILE_BYTES));
    let (status, error) = request(
        &fixture.app,
        Method::POST,
        &path,
        &fixture.owner_token,
        Some(import_body("env", oversized)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");

    let (status, error) = request(
        &fixture.app,
        Method::POST,
        &path,
        &fixture.owner_token,
        Some(import_body(
            "env",
            format!("TOO_BIG={}\n", "x".repeat(24 * 1024 + 1)),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert!(error.to_string().contains("secrets[0].value"), "{error}");

    // Hyphenated names are valid secret names but not env identifiers, so
    // these entries exercise the total stored-byte budget without tripping the
    // env-byte budget first.
    let large_total = (0..9)
        .map(|index| format!("BAD-{index}={}", "x".repeat(24 * 1024)))
        .collect::<Vec<_>>()
        .join("\n");
    let (status, error) = request(
        &fixture.app,
        Method::POST,
        &path,
        &fixture.owner_token,
        Some(import_body("env", large_total)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(
        name_count(&fixture.pool, fixture.organization, "BAD-0").await,
        0
    );
    assert_eq!(
        name_count(&fixture.pool, fixture.organization, "TOO_BIG").await,
        0
    );
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM vault_secrets WHERE organization_id = $1 AND deleted_at IS NULL",
    )
    .bind(fixture.organization)
    .fetch_one(&fixture.pool)
    .await
    .expect("remaining vault rows");
    assert_eq!(remaining, 0);
    assert_eq!(
        audit_counts(&fixture.pool, fixture.organization).await,
        (0, 0)
    );
}

#[tokio::test]
async fn authorization_and_cross_tenant_access_are_denied_without_writes() {
    let Some(fixture) = fixture("user-secrets-batch-authz").await else {
        return;
    };
    let owner_path = batch_path(&fixture, &fixture.owner.to_string(), fixture.organization);
    let (status, _) = request_raw(
        &fixture.app,
        Method::POST,
        &owner_path,
        Some(&fixture.other_token),
        Some(import_body("env", "CROSS_USER=value")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let foreign_org_path = batch_path(&fixture, "me", fixture.other_organization);
    let (status, _) = request_raw(
        &fixture.app,
        Method::POST,
        &foreign_org_path,
        Some(&fixture.owner_token),
        Some(import_body("env", "FOREIGN_ORG=value")),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let access = SecretAccess::for_owner(
        fixture.other,
        [fixture.other_organization].into_iter().collect(),
    );
    let error = fixture
        .secrets
        .import_vault_secrets(
            &access,
            fixture.organization,
            vec![SecretImportEntry::new("CROSS_TENANT", "do-not-write")],
        )
        .await
        .expect_err("foreign organization must be invisible");
    assert!(matches!(
        error,
        BatchImportError::Secrets(libredev_server::secrets::SecretsError::NotFound)
    ));
    assert_eq!(
        name_count(&fixture.pool, fixture.organization, "CROSS_USER").await,
        0
    );
    assert_eq!(
        name_count(&fixture.pool, fixture.organization, "FOREIGN_ORG").await,
        0
    );
    assert_eq!(
        name_count(&fixture.pool, fixture.organization, "CROSS_TENANT").await,
        0
    );

    // The other principal may import into its own collection in the shared
    // organization; organization membership does not grant owner-path access.
    let own_path = batch_path(&fixture, "me", fixture.organization);
    let (status, created) = request(
        &fixture.app,
        Method::POST,
        &own_path,
        &fixture.other_token,
        Some(import_body("env", "OTHER_OWN=value")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(
        name_count(&fixture.pool, fixture.organization, "OTHER_OWN").await,
        1
    );
}

#[tokio::test]
async fn service_enforces_count_and_env_budgets_transactionally() {
    let Some(fixture) = fixture("user-secrets-batch-service-budgets").await else {
        return;
    };
    let access =
        SecretAccess::for_owner(fixture.owner, [fixture.organization].into_iter().collect());
    let count_service = SecretsService::new(
        fixture.pool.clone(),
        Keyring::new(1, [0x61; 32]),
        SecretsBudgets {
            vault_per_owner: 2,
            ..SecretsBudgets::default()
        },
        DeliveryPolicy::default(),
    );
    let error = count_service
        .import_vault_secrets(
            &access,
            fixture.organization,
            vec![
                SecretImportEntry::new("COUNT_A", "a"),
                SecretImportEntry::new("COUNT_B", "b"),
                SecretImportEntry::new("COUNT_C", "c"),
            ],
        )
        .await
        .expect_err("count budget");
    assert!(matches!(
        error,
        BatchImportError::Budget {
            kind: libredev_server::secrets::BudgetKind::VaultCount,
            ..
        }
    ));
    assert_eq!(
        name_count(&fixture.pool, fixture.organization, "COUNT_A").await,
        0
    );

    let env_service = SecretsService::new(
        fixture.pool.clone(),
        Keyring::new(1, [0x61; 32]),
        SecretsBudgets {
            vault_env_stored_bytes: 1,
            ..SecretsBudgets::default()
        },
        DeliveryPolicy::default(),
    );
    let error = env_service
        .import_vault_secrets(
            &access,
            fixture.organization,
            vec![SecretImportEntry::new("ENV_TOO_BIG", "value")],
        )
        .await
        .expect_err("env budget");
    assert!(matches!(
        error,
        BatchImportError::Budget {
            kind: libredev_server::secrets::BudgetKind::VaultEnvBytes,
            ..
        }
    ));
    assert_eq!(
        name_count(&fixture.pool, fixture.organization, "ENV_TOO_BIG").await,
        0
    );
}

mod parser_tests {
    use super::*;
    use libredev_server::secrets::batch::parse_secrets_file;

    fn summary(entries: &[SecretImportEntry]) -> Vec<(String, String, String, bool)> {
        entries
            .iter()
            .map(|entry| {
                (
                    entry.name.clone(),
                    entry.value.expose().to_owned(),
                    entry.env_name.clone(),
                    entry.enabled,
                )
            })
            .collect()
    }

    #[test]
    fn env_parser_preserves_values_and_source_order() {
        let entries = parse_secrets_file(
            "env",
            "\u{feff}# comment\r\nexport EXPORTED=exported-value\r\nPLAIN=  trimmed  \r\nDQ=\"a\\nb\\t c\\\\d\\\"e\"\r\nSQ='literal \\n'\r\nHASH=value # kept\r\nEMPTY=\r\n",
        )
        .expect("env parse");
        assert_eq!(
            summary(&entries),
            vec![
                (
                    "EXPORTED".into(),
                    "exported-value".into(),
                    "EXPORTED".into(),
                    true
                ),
                ("PLAIN".into(), "trimmed".into(), "PLAIN".into(), true),
                ("DQ".into(), "a\nb\t c\\d\"e".into(), "DQ".into(), true),
                ("SQ".into(), "literal \\n".into(), "SQ".into(), true),
                ("HASH".into(), "value # kept".into(), "HASH".into(), true),
                ("EMPTY".into(), String::new(), "EMPTY".into(), true),
            ]
        );
    }

    #[test]
    fn json_and_yaml_require_flat_string_maps() {
        let json =
            parse_secrets_file("json", r#"{"A":"1","B":"two","C":"a=b#c"}"#).expect("JSON parse");
        assert_eq!(summary(&json)[0].0, "A");
        assert_eq!(summary(&json)[1].1, "two");

        let yaml =
            parse_secrets_file("yaml", "A: one\nB: \"two\"\nC: 'a=b#c'\n").expect("YAML parse");
        assert_eq!(summary(&yaml)[2].1, "a=b#c");

        for (format, content) in [("json", "\"super-secret\""), ("yaml", "super-secret")] {
            let error = parse_secrets_file(format, content).expect_err("wrong root type");
            assert!(!error.to_string().contains("super-secret"), "{error}");
        }

        for (format, content) in [
            ("json", r#"{"A":1}"#),
            ("json", r#"{"A":{"nested":"x"}}"#),
            ("json", r#"["A"]"#),
            ("json", r#"{"A":"1"} {"B":"2"}"#),
            ("yaml", "PORT: 8080\n"),
            ("yaml", "FLAG: true\n"),
            ("yaml", "OUTER:\n  inner: x\n"),
            ("yaml", "a: &a \"x\"\nb: *a\n"),
            ("yaml", "A: one\n---\nB: two\n"),
        ] {
            assert!(
                parse_secrets_file(format, content).is_err(),
                "{format} input should be rejected: {content}"
            );
        }
    }

    #[test]
    fn duplicate_keys_and_malformed_env_are_rejected() {
        for (format, content) in [
            ("env", "DUP=a\nDUP=b"),
            ("json", r#"{"DUP":"a","DUP":"b"}"#),
            ("yaml", "DUP: a\nDUP: b\n"),
            ("env", "OK=value\nNO_EQUALS"),
            ("env", "=value"),
            ("env", "KEY=\"unterminated"),
            ("env", "KEY='abc' trailing"),
        ] {
            assert!(
                parse_secrets_file(format, content).is_err(),
                "{format} input should be rejected: {content}"
            );
        }
    }

    #[test]
    fn non_injectable_keys_are_disabled_and_debug_is_redacted() {
        let entries = parse_secrets_file("env", "GOOD=super-secret\nMY-TOKEN=other\nPATH=system\n")
            .expect("parse");
        assert!(entries[0].enabled);
        assert_eq!(entries[0].env_name, "GOOD");
        assert!(!entries[1].enabled);
        assert!(entries[1].env_name.is_empty());
        assert!(!entries[2].enabled);
        assert!(!format!("{:?}", entries[0]).contains("super-secret"));
    }

    #[test]
    fn file_size_and_entry_count_are_bounded() {
        let too_large = format!("KEY={}", "a".repeat(batch::MAX_SECRETS_FILE_BYTES));
        assert!(parse_secrets_file("env", &too_large).is_err());
        let too_many = (0..=batch::MAX_BATCH_SECRETS)
            .map(|index| format!("KEY_{index}=value"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(parse_secrets_file("env", &too_many).is_err());
        assert!(parse_secrets_file("env", "# only a comment").is_err());
        assert!(parse_secrets_file("toml", "A=1").is_err());
    }
}
