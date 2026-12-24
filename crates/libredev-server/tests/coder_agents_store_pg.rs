//! Shared in-memory/Postgres parity and real-Postgres concurrency tests.

use std::sync::Arc;

use libredev_crypto::envelope::Keyring;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::coder_agents::*;
use libredev_types::coder_agents::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Clone, Copy)]
struct Ids {
    org_a: Uuid,
    org_b: Uuid,
    owner: Uuid,
    other_user: Uuid,
}

fn update_chat(expected_revision: u64) -> UpdateChat {
    UpdateChat {
        schema_version: 1,
        expected_revision,
        title: None,
        status: None,
        provider_id: None,
        model_id: None,
    }
}

fn message_input(content: &str) -> CreateChatMessage {
    CreateChatMessage {
        schema_version: 1,
        content: content.to_owned(),
        attachment_ids: Vec::new(),
        skill_ids: Vec::new(),
    }
}

fn run_input(message_id: Uuid, provider_id: Uuid, key: &str) -> NewChatRun {
    NewChatRun {
        message_id,
        idempotency_key: key.to_owned(),
        provider_id,
        model_id: "model-1".to_owned(),
        status: ChatRunStatus::Queued,
        attempts: 0,
        lease_owner: None,
        lease_expires_at: None,
    }
}

fn encrypted(kind: &str) -> EncryptedCredential {
    EncryptedCredential {
        row_id: None,
        kind: kind.to_owned(),
        label: "primary".to_owned(),
        ciphertext: vec![1, 2, 3],
        key_version: 1,
    }
}

fn mcp_input() -> McpCredentialInput {
    McpCredentialInput {
        label: "primary".to_owned(),
        headers: WriteOnlySecret::from_string("{\"authorization\":\"Bearer canary\"}".to_owned()),
    }
}

/// The same assertions run against both store implementations. In particular,
/// a failed message write must leave neither a message nor its event behind.
async fn parity(store: &dyn CoderAgentStore, ids: Ids, provider: AiProvider, chat: Chat) {
    assert!(store.get_chat(ids.org_b, chat.id).await.unwrap().is_none());
    assert!(
        store
            .update_chat(ids.org_a, chat.id, &update_chat(99))
            .await
            .is_err()
    );
    let updated = store
        .update_chat(
            ids.org_a,
            chat.id,
            &UpdateChat {
                title: Some("parity".to_owned()),
                ..update_chat(1)
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.revision, 2);

    let invalid = CreateChatMessage {
        attachment_ids: vec![Uuid::now_v7()],
        ..message_input("rollback")
    };
    assert!(
        store
            .create_message(ids.owner, ids.org_a, chat.id, &invalid)
            .await
            .is_err()
    );
    assert_eq!(
        store.list_messages(ids.org_a, chat.id).await.unwrap(),
        Vec::new()
    );
    assert_eq!(
        store.list_events(ids.org_a, chat.id, None).await.unwrap(),
        Vec::new()
    );

    let (message, message_event) = store
        .create_message(ids.owner, ids.org_a, chat.id, &message_input("one"))
        .await
        .unwrap();
    assert_eq!(message.message_number, 1);
    assert_eq!(message_event.id, 1);
    let attachment_input = NewAttachment {
        filename: "notes.txt".to_owned(),
        media_type: "text/plain".to_owned(),
        content: WriteOnlyBytes::from_bytes(vec![8, 9, 10]),
    };
    let receipt = store
        .create_attachment(ids.owner, ids.org_a, chat.id, attachment_input.clone())
        .await
        .unwrap();
    assert!(!receipt.duplicate);
    assert_eq!(receipt.attachment.owner_id, ids.owner);
    let duplicate = store
        .create_attachment(ids.owner, ids.org_a, chat.id, attachment_input)
        .await
        .unwrap();
    assert!(duplicate.duplicate);
    assert!(
        store
            .get_attachment(ids.org_b, chat.id, receipt.attachment.id)
            .await
            .unwrap()
            .is_none()
    );
    let sealed = store
        .attachment_for_runtime(ids.org_a, chat.id, receipt.attachment.id)
        .await
        .unwrap()
        .expect("sealed attachment");
    assert_eq!(sealed.record().size_bytes, 3);
    assert_eq!(
        sealed.record().sha256,
        hex::encode(sha2::Sha256::digest([8, 9, 10]))
    );
    assert!(!format!("{sealed:?}").contains("ciphertext\":"));
    assert!(
        store
            .update_message(
                ids.owner,
                ids.org_a,
                chat.id,
                message.id,
                &UpdateChatMessage {
                    schema_version: 1,
                    expected_revision: 0,
                    content: Some("stale".to_owned()),
                    attachment_ids: None,
                    skill_ids: None,
                },
            )
            .await
            .is_err()
    );
    let (edited, edit_event) = store
        .update_message(
            ids.owner,
            ids.org_a,
            chat.id,
            message.id,
            &UpdateChatMessage {
                schema_version: 1,
                expected_revision: 1,
                content: Some("edited".to_owned()),
                attachment_ids: Some(Vec::new()),
                skill_ids: Some(Vec::new()),
            },
        )
        .await
        .unwrap();
    assert_eq!(edited.revision, 2);
    assert_eq!(edited.content, "edited");
    assert_eq!(edit_event.id, 2);
    let (run, _) = store
        .create_run(
            ids.org_a,
            chat.id,
            run_input(message.id, provider.id, "one"),
        )
        .await
        .unwrap();
    assert!(
        store
            .create_run(
                ids.org_a,
                chat.id,
                run_input(message.id, provider.id, "two"),
            )
            .await
            .is_err()
    );
    store
        .finish_run(ids.org_a, chat.id, run.id, ChatRunStatus::Succeeded, None)
        .await
        .unwrap();
    store
        .create_run(
            ids.org_a,
            chat.id,
            run_input(message.id, provider.id, "two"),
        )
        .await
        .unwrap();

    let credential = store
        .put_provider_credential(ids.org_a, provider.id, None, 0, encrypted("api_key"))
        .await
        .unwrap();
    assert_eq!(credential.revision, 1);
    assert!(
        store
            .put_provider_credential(
                ids.org_a,
                provider.id,
                Some(credential.id),
                0,
                encrypted("api_key"),
            )
            .await
            .is_err()
    );
    let rotated = store
        .put_provider_credential(
            ids.org_a,
            provider.id,
            Some(credential.id),
            1,
            encrypted("api_key"),
        )
        .await
        .unwrap();
    assert_eq!(rotated.revision, 2);
    let provider_view = store
        .get_provider(ids.org_a, provider.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(provider_view.credentials.len(), 1);
    let deleted = store
        .delete_provider_credential(ids.org_a, provider.id, credential.id, 2)
        .await
        .unwrap();
    assert!(!deleted.configured);
    let recreated = store
        .put_provider_credential(ids.org_a, provider.id, None, 0, encrypted("api_key"))
        .await
        .unwrap();
    assert_eq!(recreated.revision, 1);
    let personal = store
        .put_user_provider_credential(ids.owner, ids.org_a, provider.id, 0, encrypted("api_key"))
        .await
        .unwrap();
    assert!(
        store
            .put_user_provider_credential(
                ids.other_user,
                ids.org_a,
                provider.id,
                0,
                encrypted("api_key"),
            )
            .await
            .is_err()
    );

    let personal_deleted = store
        .delete_user_provider_credential(ids.owner, ids.org_a, provider.id, 1)
        .await
        .unwrap();
    assert!(!personal_deleted.configured);
    let personal_recreated = store
        .put_user_provider_credential(ids.owner, ids.org_a, provider.id, 0, encrypted("api_key"))
        .await
        .unwrap();
    assert_eq!(personal_recreated.revision, 1);
    assert_ne!(personal_recreated.id, personal.id);

    let skill = store
        .write_user_skill(
            ids.owner,
            UserSkillWrite::Create(CreateUserSkill {
                schema_version: 1,
                name: "skill".to_owned(),
                description: String::new(),
                content: "instructions".to_owned(),
            }),
        )
        .await
        .unwrap();
    store
        .write_user_skill(
            ids.owner,
            UserSkillWrite::Delete {
                id: skill.id,
                expected_revision: 1,
            },
        )
        .await
        .unwrap();
    store
        .write_user_skill(
            ids.owner,
            UserSkillWrite::Create(CreateUserSkill {
                schema_version: 1,
                name: "skill".to_owned(),
                description: String::new(),
                content: "replacement".to_owned(),
            }),
        )
        .await
        .unwrap();

    let server = store
        .write_mcp_server(
            ids.org_a,
            ids.owner,
            McpServerWrite::Create(CreateMcpServer {
                schema_version: 1,
                organization_id: ids.org_a,
                name: "mcp".to_owned(),
                url: "https://mcp.example.com".to_owned(),
                transport: McpTransport::StreamableHttp,
                enabled: true,
                timeout_ms: Some(1000),
            }),
        )
        .await
        .unwrap();
    let mcp_credential = store
        .put_mcp_credential(ids.org_a, server.id, None, 0, mcp_input())
        .await
        .unwrap();
    let mcp_deleted = store
        .delete_mcp_credential(ids.org_a, server.id, mcp_credential.id, 1)
        .await
        .unwrap();
    assert!(!mcp_deleted.configured);
    store
        .put_mcp_credential(ids.org_a, server.id, None, 0, mcp_input())
        .await
        .unwrap();
    let oauth = store
        .put_oauth_state(NewOAuthState {
            user_id: ids.owner,
            server_id: server.id,
            redirect_uri: "https://app.example.com/callback".to_owned(),
            expires_at: chrono::Utc::now() + chrono::Duration::minutes(5),
        })
        .await
        .unwrap();
    let raw_state = oauth.state.as_str().to_owned();
    assert_ne!(oauth.record.state_hash, raw_state);
    assert!(
        store
            .consume_oauth_state(ids.owner, server.id, &raw_state)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .consume_oauth_state(ids.owner, server.id, &raw_state)
            .await
            .unwrap()
            .is_none()
    );
    let token = NewOAuthToken {
        user_id: ids.owner,
        server_id: server.id,
        access_token: WriteOnlySecret::from_string("access-canary".to_owned()),
        refresh_token: Some(WriteOnlySecret::from_string("refresh-canary".to_owned())),
        expires_at: None,
    };
    store.put_oauth_token(token.clone()).await.unwrap();
    store
        .delete_oauth_token(ids.owner, server.id)
        .await
        .unwrap();
    store.put_oauth_token(token).await.unwrap();

    let organization_skill = store
        .write_organization_skill(
            ids.org_a,
            ids.owner,
            OrganizationSkillWrite::Create(CreateOrganizationSkill {
                schema_version: 1,
                organization_id: ids.org_a,
                name: "org-skill".to_owned(),
                description: String::new(),
                content: "instructions".to_owned(),
            }),
        )
        .await
        .unwrap();
    let settings = store
        .upsert_skill_settings(
            ids.org_a,
            &UpdateSkillSettings {
                schema_version: 1,
                expected_revision: 0,
                enabled_skill_ids: vec![organization_skill.id],
                default_instructions: "default".to_owned(),
            },
        )
        .await
        .unwrap();
    assert_eq!(settings.revision, 1);
    assert!(
        store
            .upsert_skill_settings(
                ids.org_a,
                &UpdateSkillSettings {
                    schema_version: 1,
                    expected_revision: 0,
                    enabled_skill_ids: vec![],
                    default_instructions: String::new(),
                },
            )
            .await
            .is_err()
    );
    store
        .upsert_skill_settings(
            ids.org_a,
            &UpdateSkillSettings {
                schema_version: 1,
                expected_revision: 1,
                enabled_skill_ids: vec![organization_skill.id],
                default_instructions: "updated".to_owned(),
            },
        )
        .await
        .unwrap();
    store
        .upsert_user_skill_preference(
            ids.owner,
            ids.org_a,
            &UpdateSkillPreference {
                schema_version: 1,
                expected_revision: 0,
                enabled_skill_ids: vec![organization_skill.id],
                instructions: "mine".to_owned(),
            },
        )
        .await
        .unwrap();

    let other_skill = store
        .write_organization_skill(
            ids.org_b,
            ids.other_user,
            OrganizationSkillWrite::Create(CreateOrganizationSkill {
                schema_version: 1,
                organization_id: ids.org_b,
                name: "other-skill".to_owned(),
                description: String::new(),
                content: "other".to_owned(),
            }),
        )
        .await
        .unwrap();
    assert!(
        store
            .upsert_user_skill_preference(
                ids.owner,
                ids.org_a,
                &UpdateSkillPreference {
                    schema_version: 1,
                    expected_revision: 1,
                    enabled_skill_ids: vec![other_skill.id],
                    instructions: "cross tenant".to_owned(),
                },
            )
            .await
            .is_err()
    );

    store
        .write_provider(
            ids.org_a,
            ids.owner,
            ProviderWrite::Delete {
                id: provider.id,
                expected_revision: provider.revision,
            },
        )
        .await
        .unwrap();
    let replacement = store
        .write_provider(
            ids.org_a,
            ids.owner,
            ProviderWrite::Create(CreateAiProvider {
                schema_version: 1,
                organization_id: ids.org_a,
                name: provider.name.clone(),
                provider_type: AiProviderType::OpenaiCompatible,
                base_url: provider.base_url.clone(),
                enabled: true,
                model_allowlist: vec![],
            }),
        )
        .await
        .unwrap();
    assert_ne!(replacement.id, provider.id);

    for n in 0..2 {
        store
            .append_event(
                ids.org_a,
                chat.id,
                NewChatEvent {
                    message_id: None,
                    run_id: None,
                    kind: ChatEventKind::Delta,
                    payload: json!({"text": n.to_string()}),
                },
            )
            .await
            .unwrap();
    }
    let events = store.list_events(ids.org_a, chat.id, None).await.unwrap();
    let numbers: Vec<u64> = events.iter().map(|event| event.id).collect();
    assert_eq!(numbers, (1..=numbers.len() as u64).collect::<Vec<_>>());
}

async fn memory_parity_fixture() -> (InMemoryCoderAgentStore, Ids, AiProvider, Chat) {
    let store =
        InMemoryCoderAgentStore::with_keyring(libredev_crypto::envelope::Keyring::new(1, [7; 32]));
    let ids = Ids {
        org_a: Uuid::now_v7(),
        org_b: Uuid::now_v7(),
        owner: Uuid::now_v7(),
        other_user: Uuid::now_v7(),
    };
    store.seed_organization(ids.org_a);
    store.seed_organization(ids.org_b);
    store.seed_membership(ids.owner, ids.org_a);
    store.seed_membership(ids.other_user, ids.org_b);
    let provider = store
        .write_provider(
            ids.org_a,
            ids.owner,
            ProviderWrite::Create(CreateAiProvider {
                schema_version: 1,
                organization_id: ids.org_a,
                name: "provider".to_owned(),
                provider_type: AiProviderType::OpenaiCompatible,
                base_url: "https://provider.example.com".to_owned(),
                enabled: true,
                model_allowlist: vec![],
            }),
        )
        .await
        .unwrap();
    let workspace = Uuid::now_v7();
    store.seed_workspace(workspace, ids.org_a);
    let chat = store
        .create_chat(
            ids.owner,
            &CreateChat {
                schema_version: 1,
                organization_id: ids.org_a,
                workspace_id: Some(workspace),
                title: "parity".to_owned(),
                provider_id: provider.id,
                model_id: "model-1".to_owned(),
            },
        )
        .await
        .unwrap();
    (store, ids, provider, chat)
}

#[tokio::test]
async fn in_memory_backend_satisfies_parity_contract() {
    let (store, ids, provider, chat) = memory_parity_fixture().await;
    parity(&store, ids, provider, chat).await;
}

struct PgFixture {
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    store: SqlCoderAgentStore,
    keyring: Arc<Keyring>,
    ids: Ids,
    provider: AiProvider,
    chat: Chat,
}

impl PgFixture {
    async fn start(tag: &str) -> Option<Self> {
        let pg = TestPg::start_or_skip()
            .await
            .expect("classify Postgres availability")?;
        let fresh = pg.fresh_db(tag).await.unwrap();
        let pool = fresh.pool().await.unwrap();
        let migrations = bundled_migrations().expect("load migrations");
        migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .unwrap();
        let ids = Ids {
            org_a: Uuid::now_v7(),
            org_b: Uuid::now_v7(),
            owner: Uuid::now_v7(),
            other_user: Uuid::now_v7(),
        };
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, $2), ($3, $4)")
            .bind(ids.org_a)
            .bind(format!("org-a-{}", ids.org_a))
            .bind(ids.org_b)
            .bind(format!("org-b-{}", ids.org_b))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2), ($3, $4)",
        )
        .bind(ids.owner)
        .bind(ids.org_a)
        .bind(ids.other_user)
        .bind(ids.org_b)
        .execute(&pool)
        .await
        .unwrap();
        let workspace = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name) \
             VALUES ($1, $2, $3, $4, 'parity-workspace')",
        )
        .bind(workspace)
        .bind(ids.org_a)
        .bind(ids.owner)
        .bind(Uuid::now_v7())
        .execute(&pool)
        .await
        .unwrap();
        let keyring = Arc::new(Keyring::new(1, [7; 32]));
        let store = SqlCoderAgentStore::new_shared(pool.clone(), Some(keyring.clone()));
        let provider = store
            .write_provider(
                ids.org_a,
                ids.owner,
                ProviderWrite::Create(CreateAiProvider {
                    schema_version: 1,
                    organization_id: ids.org_a,
                    name: "provider".to_owned(),
                    provider_type: AiProviderType::OpenaiCompatible,
                    base_url: "https://provider.example.com".to_owned(),
                    enabled: true,
                    model_allowlist: vec![],
                }),
            )
            .await
            .unwrap();
        let chat = store
            .create_chat(
                ids.owner,
                &CreateChat {
                    schema_version: 1,
                    organization_id: ids.org_a,
                    workspace_id: Some(workspace),
                    title: "parity".to_owned(),
                    provider_id: provider.id,
                    model_id: "model-1".to_owned(),
                },
            )
            .await
            .unwrap();
        Some(Self {
            _pg: pg,
            fresh,
            pool,
            store,
            keyring,
            ids,
            provider,
            chat,
        })
    }

    async fn destroy(self) {
        self.pool.close().await;
        self.fresh.destroy().await.unwrap();
    }
}

#[tokio::test]
async fn postgres_backend_satisfies_parity_contract() {
    let Some(fixture) = PgFixture::start("ca_parity").await else {
        return;
    };
    parity(
        &fixture.store,
        fixture.ids,
        fixture.provider.clone(),
        fixture.chat.clone(),
    )
    .await;
    fixture.destroy().await;
}

#[tokio::test]
async fn postgres_security_broker_parity() {
    let Some(fixture) = PgFixture::start("ca_security").await else {
        return;
    };
    let store = Arc::new(fixture.store.clone());
    let broker = CoderAgentSecurityBroker::new_shared(store.clone(), Some(fixture.keyring.clone()));
    let (message, _) = store
        .create_message(
            fixture.ids.owner,
            fixture.ids.org_a,
            fixture.chat.id,
            &message_input("security"),
        )
        .await
        .unwrap();
    let mut run_input = run_input(message.id, fixture.provider.id, "security-run");
    run_input.lease_owner = Some(format!("worker_{}", Uuid::now_v7()));
    let (run, _) = store
        .create_run(fixture.ids.org_a, fixture.chat.id, run_input)
        .await
        .unwrap();
    let lease = broker
        .open_lease(fixture.ids.org_a, fixture.chat.id, run.id)
        .await
        .expect("Postgres lease");
    assert_eq!(lease.as_str().len(), 64);

    let receipt = store
        .create_attachment(
            fixture.ids.owner,
            fixture.ids.org_a,
            fixture.chat.id,
            NewAttachment {
                filename: "pg.txt".to_owned(),
                media_type: "text/plain".to_owned(),
                content: WriteOnlyBytes::from_bytes(b"pg-attachment".to_vec()),
            },
        )
        .await
        .unwrap();
    let attachment = broker
        .open_attachment(fixture.ids.org_a, fixture.chat.id, receipt.attachment.id)
        .await
        .expect("Postgres attachment");
    assert_eq!(attachment.as_bytes(), b"pg-attachment");

    let server = store
        .write_mcp_server(
            fixture.ids.org_a,
            fixture.ids.owner,
            McpServerWrite::Create(CreateMcpServer {
                schema_version: 1,
                organization_id: fixture.ids.org_a,
                name: "security-mcp".to_owned(),
                url: "https://mcp.example.com".to_owned(),
                transport: McpTransport::StreamableHttp,
                enabled: true,
                timeout_ms: Some(1000),
            }),
        )
        .await
        .unwrap();
    let credential = store
        .put_mcp_credential(fixture.ids.org_a, server.id, None, 0, mcp_input())
        .await
        .unwrap();
    let headers = broker
        .open_mcp_credential(fixture.ids.org_a, server.id, credential.id)
        .await
        .expect("Postgres MCP credential");
    assert!(headers.as_str().contains("canary"));

    let oauth = store
        .put_oauth_state(NewOAuthState {
            user_id: fixture.ids.owner,
            server_id: server.id,
            redirect_uri: "https://app.example.com/callback".to_owned(),
            expires_at: chrono::Utc::now() + chrono::Duration::minutes(5),
        })
        .await
        .unwrap();
    let raw_state = oauth.state.as_str().to_owned();
    assert_eq!(
        oauth.record.state_hash,
        hex::encode(Sha256::digest(raw_state.as_bytes()))
    );
    let verifier = broker
        .open_pkce(fixture.ids.owner, server.id, &raw_state)
        .await
        .expect("Postgres PKCE");
    assert_eq!(verifier.as_str().len(), 64);

    store
        .put_oauth_token(NewOAuthToken {
            user_id: fixture.ids.owner,
            server_id: server.id,
            access_token: WriteOnlySecret::from_string("pg-access".to_owned()),
            refresh_token: Some(WriteOnlySecret::from_string("pg-refresh".to_owned())),
            expires_at: None,
        })
        .await
        .unwrap();
    let tokens = broker
        .open_oauth_tokens(fixture.ids.owner, server.id)
        .await
        .expect("Postgres OAuth tokens");
    assert_eq!(tokens.access_token.as_str(), "pg-access");
    assert_eq!(
        tokens.refresh_token.as_ref().expect("refresh").as_str(),
        "pg-refresh"
    );

    let wrong = CoderAgentSecurityBroker::with_keyring(store, Keyring::new(1, [8; 32]));
    assert!(
        wrong
            .open_lease(fixture.ids.org_a, fixture.chat.id, run.id)
            .await
            .is_err()
    );
    assert!(
        wrong
            .open_attachment(fixture.ids.org_a, fixture.chat.id, receipt.attachment.id)
            .await
            .is_err()
    );
    assert!(
        wrong
            .open_pkce(fixture.ids.owner, server.id, &raw_state)
            .await
            .is_err()
    );
    assert!(
        wrong
            .open_oauth_tokens(fixture.ids.owner, server.id)
            .await
            .is_err()
    );
    fixture.destroy().await;
}

#[tokio::test]
async fn postgres_event_numbers_are_serialized_under_chat_lock() {
    let Some(fixture) = PgFixture::start("ca_events").await else {
        return;
    };
    let store = Arc::new(fixture.store.clone());
    let (message, _) = store
        .create_message(
            fixture.ids.owner,
            fixture.ids.org_a,
            fixture.chat.id,
            &message_input("events"),
        )
        .await
        .unwrap();
    let _ = message;
    let mut tasks = Vec::new();
    for n in 0..8 {
        let store = Arc::clone(&store);
        let ids = fixture.ids;
        let chat_id = fixture.chat.id;
        tasks.push(tokio::spawn(async move {
            store
                .append_event(
                    ids.org_a,
                    chat_id,
                    NewChatEvent {
                        message_id: None,
                        run_id: None,
                        kind: ChatEventKind::Delta,
                        payload: json!({"text": n.to_string()}),
                    },
                )
                .await
        }));
    }
    for task in tasks {
        task.await.unwrap().unwrap();
    }
    let events = store
        .list_events(fixture.ids.org_a, fixture.chat.id, None)
        .await
        .unwrap();
    let numbers: Vec<u64> = events.iter().map(|event| event.id).collect();
    assert_eq!(numbers, (1..=numbers.len() as u64).collect::<Vec<_>>());
    fixture.destroy().await;
}
