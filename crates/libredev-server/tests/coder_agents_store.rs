//! In-memory contract tests for the coder-agents store.

use std::sync::Arc;

use libredev_server::coder_agents::*;
use libredev_types::coder_agents::*;
use serde_json::json;
use uuid::Uuid;

struct Context {
    store: InMemoryCoderAgentStore,
    org_a: Uuid,
    org_b: Uuid,
    owner: Uuid,
    other_user: Uuid,
    provider_a: AiProvider,
    provider_b: AiProvider,
    workspace_a: Uuid,
    chat: Chat,
}

async fn provider(
    store: &InMemoryCoderAgentStore,
    organization_id: Uuid,
    owner_id: Uuid,
    name: &str,
) -> AiProvider {
    store
        .write_provider(
            organization_id,
            owner_id,
            ProviderWrite::Create(CreateAiProvider {
                schema_version: 1,
                organization_id,
                name: name.to_owned(),
                provider_type: AiProviderType::OpenaiCompatible,
                base_url: "https://provider.example.com".to_owned(),
                enabled: true,
                model_allowlist: vec!["model-1".to_owned()],
            }),
        )
        .await
        .expect("create provider")
}

async fn chat(
    store: &InMemoryCoderAgentStore,
    owner_id: Uuid,
    organization_id: Uuid,
    provider_id: Uuid,
    workspace_id: Option<Uuid>,
) -> Chat {
    store
        .create_chat(
            owner_id,
            &CreateChat {
                schema_version: 1,
                organization_id,
                workspace_id,
                title: "contract chat".to_owned(),
                provider_id,
                model_id: "model-1".to_owned(),
            },
        )
        .await
        .expect("create chat")
}

async fn context() -> Context {
    let store =
        InMemoryCoderAgentStore::with_keyring(libredev_crypto::envelope::Keyring::new(1, [7; 32]));
    let org_a = Uuid::now_v7();
    let org_b = Uuid::now_v7();
    let owner = Uuid::now_v7();
    let other_user = Uuid::now_v7();
    store.seed_organization(org_a);
    store.seed_organization(org_b);
    store.seed_membership(owner, org_a);
    store.seed_membership(other_user, org_b);
    let provider_a = provider(&store, org_a, owner, "provider-a").await;
    let provider_b = provider(&store, org_b, other_user, "provider-b").await;
    let workspace_a = Uuid::now_v7();
    store.seed_workspace(workspace_a, org_a);
    let chat = chat(&store, owner, org_a, provider_a.id, Some(workspace_a)).await;
    Context {
        store,
        org_a,
        org_b,
        owner,
        other_user,
        provider_a,
        provider_b,
        workspace_a,
        chat,
    }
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

fn mcp_input() -> McpCredentialInput {
    McpCredentialInput {
        label: "primary".to_owned(),
        headers: WriteOnlySecret::from_string("{\"authorization\":\"Bearer canary\"}".to_owned()),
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

#[tokio::test]
async fn chat_revision_acl_isolation_and_rollback() {
    let context = context().await;
    let store = &context.store;
    assert_eq!(context.chat.workspace_id, Some(context.workspace_a));
    let cross_tenant = store
        .create_chat(
            context.owner,
            &CreateChat {
                schema_version: 1,
                organization_id: context.org_a,
                workspace_id: None,
                title: "cross tenant".to_owned(),
                provider_id: context.provider_b.id,
                model_id: "model-1".to_owned(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(cross_tenant, StoreError::Isolation));
    assert!(
        store
            .get_chat(context.org_b, context.chat.id)
            .await
            .unwrap()
            .is_none()
    );

    let error = store
        .update_chat(context.org_a, context.chat.id, &update_chat(99))
        .await
        .unwrap_err();
    assert!(matches!(error, StoreError::RevisionConflict { .. }));
    let updated = store
        .update_chat(
            context.org_a,
            context.chat.id,
            &UpdateChat {
                title: Some("updated".to_owned()),
                ..update_chat(1)
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.revision, 2);

    let acl = store
        .set_chat_acl(
            context.org_a,
            context.chat.id,
            &ChatAclMutation {
                schema_version: 1,
                expected_revision: 2,
                acl: AclMutation {
                    user_grants: vec![AclMutationGrant {
                        principal_id: context.other_user,
                        actions: vec!["read".to_owned()],
                    }],
                    group_grants: Vec::new(),
                },
            },
        )
        .await
        .unwrap();
    assert_eq!(acl.revision, 3);
    assert_eq!(acl.acl.user_grants.len(), 1);
    assert!(
        store
            .update_chat(context.org_a, context.chat.id, &update_chat(2))
            .await
            .is_err()
    );

    let invalid = CreateChatMessage {
        attachment_ids: vec![Uuid::now_v7()],
        ..message_input("must roll back")
    };
    assert!(
        store
            .create_message(context.owner, context.org_a, context.chat.id, &invalid)
            .await
            .is_err()
    );
    assert_eq!(
        store
            .list_messages(context.org_a, context.chat.id)
            .await
            .unwrap(),
        Vec::new()
    );
    assert_eq!(
        store
            .list_events(context.org_a, context.chat.id, None)
            .await
            .unwrap(),
        Vec::new()
    );

    let (first, first_event) = store
        .create_message(
            context.owner,
            context.org_a,
            context.chat.id,
            &message_input("one"),
        )
        .await
        .unwrap();
    let (second, second_event) = store
        .create_message(
            context.owner,
            context.org_a,
            context.chat.id,
            &message_input("two"),
        )
        .await
        .unwrap();
    assert_eq!((first.message_number, second.message_number), (1, 2));
    assert_eq!((first_event.id, second_event.id), (1, 2));

    store
        .delete_chat(context.org_a, context.chat.id, 3)
        .await
        .unwrap();
    assert!(
        store
            .get_chat(context.org_a, context.chat.id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn active_run_and_concurrent_event_numbering() {
    let context = context().await;
    let store = Arc::new(context.store);
    let (message, _) = store
        .create_message(
            context.owner,
            context.org_a,
            context.chat.id,
            &message_input("run"),
        )
        .await
        .unwrap();
    let (run, _) = store
        .create_run(
            context.org_a,
            context.chat.id,
            run_input(message.id, context.provider_a.id, "run-one"),
        )
        .await
        .unwrap();
    assert!(
        store
            .create_run(
                context.org_a,
                context.chat.id,
                run_input(message.id, context.provider_a.id, "run-two"),
            )
            .await
            .is_err()
    );
    store
        .finish_run(
            context.org_a,
            context.chat.id,
            run.id,
            ChatRunStatus::Succeeded,
            None,
        )
        .await
        .unwrap();
    store
        .create_run(
            context.org_a,
            context.chat.id,
            run_input(message.id, context.provider_a.id, "run-two"),
        )
        .await
        .unwrap();

    let before = store
        .list_events(context.org_a, context.chat.id, None)
        .await
        .unwrap()
        .len();
    let mut tasks = Vec::new();
    for n in 0..8 {
        let store = Arc::clone(&store);
        tasks.push(tokio::spawn(async move {
            store
                .append_event(
                    context.org_a,
                    context.chat.id,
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
        .list_events(context.org_a, context.chat.id, None)
        .await
        .unwrap();
    assert_eq!(events.len(), before + 8);
    let numbers: Vec<u64> = events.iter().map(|event| event.id).collect();
    assert_eq!(numbers, (1..=numbers.len() as u64).collect::<Vec<_>>());
}

#[tokio::test]
async fn credential_revision_and_soft_delete_uniqueness() {
    let context = context().await;
    let store = &context.store;
    let encrypted = || EncryptedCredential {
        row_id: None,
        kind: "api_key".to_owned(),
        label: "primary".to_owned(),
        ciphertext: vec![1, 2, 3],
        key_version: 1,
    };
    let credential = store
        .put_provider_credential(context.org_a, context.provider_a.id, None, 0, encrypted())
        .await
        .unwrap();
    assert_eq!(credential.revision, 1);
    assert!(
        store
            .put_provider_credential(
                context.org_a,
                context.provider_a.id,
                Some(credential.id),
                0,
                encrypted(),
            )
            .await
            .is_err()
    );
    let rotated = store
        .put_provider_credential(
            context.org_a,
            context.provider_a.id,
            Some(credential.id),
            1,
            encrypted(),
        )
        .await
        .unwrap();
    assert_eq!(rotated.revision, 2);
    assert!(
        store
            .put_provider_credential(context.org_b, context.provider_a.id, None, 0, encrypted(),)
            .await
            .is_err()
    );

    let personal = store
        .put_user_provider_credential(
            context.owner,
            context.org_a,
            context.provider_a.id,
            0,
            encrypted(),
        )
        .await
        .unwrap();
    assert_eq!(personal.revision, 1);
    assert!(
        store
            .put_user_provider_credential(
                context.other_user,
                context.org_a,
                context.provider_a.id,
                0,
                encrypted(),
            )
            .await
            .is_err()
    );
    store
        .put_user_provider_credential(
            context.owner,
            context.org_a,
            context.provider_a.id,
            1,
            encrypted(),
        )
        .await
        .unwrap();

    store
        .write_provider(
            context.org_a,
            context.owner,
            ProviderWrite::Delete {
                id: context.provider_a.id,
                expected_revision: context.provider_a.revision,
            },
        )
        .await
        .unwrap();
    assert!(
        store
            .get_provider(context.org_a, context.provider_a.id)
            .await
            .unwrap()
            .is_none()
    );
    let replacement = provider(store, context.org_a, context.owner, "provider-a").await;
    assert_ne!(replacement.id, context.provider_a.id);

    let skill = store
        .write_user_skill(
            context.owner,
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
            context.owner,
            UserSkillWrite::Delete {
                id: skill.id,
                expected_revision: 1,
            },
        )
        .await
        .unwrap();
    let replacement = store
        .write_user_skill(
            context.owner,
            UserSkillWrite::Create(CreateUserSkill {
                schema_version: 1,
                name: "skill".to_owned(),
                description: String::new(),
                content: "new instructions".to_owned(),
            }),
        )
        .await
        .unwrap();
    assert_ne!(replacement.id, skill.id);
}

#[tokio::test]
async fn mcp_oauth_and_skill_settings_contracts() {
    let context = context().await;
    let store = &context.store;
    let server = store
        .write_mcp_server(
            context.org_a,
            context.owner,
            McpServerWrite::Create(CreateMcpServer {
                schema_version: 1,
                organization_id: context.org_a,
                name: "mcp".to_owned(),
                url: "https://mcp.example.com".to_owned(),
                transport: McpTransport::StreamableHttp,
                enabled: true,
                timeout_ms: Some(1000),
            }),
        )
        .await
        .unwrap();
    let credential = store
        .put_mcp_credential(context.org_a, server.id, None, 0, mcp_input())
        .await
        .unwrap();
    assert_eq!(credential.revision, 1);
    store
        .put_mcp_credential(
            context.org_a,
            server.id,
            Some(credential.id),
            1,
            mcp_input(),
        )
        .await
        .unwrap();
    let mut wrong_headers = mcp_input();
    wrong_headers.headers = WriteOnlySecret::from_string("not-json".to_owned());
    assert!(
        store
            .put_mcp_credential(context.org_a, server.id, None, 0, wrong_headers)
            .await
            .is_err()
    );

    let oauth = store
        .put_oauth_state(NewOAuthState {
            user_id: context.owner,
            server_id: server.id,
            redirect_uri: "https://app.example.com/callback".to_owned(),
            expires_at: chrono::Utc::now() + chrono::Duration::minutes(5),
        })
        .await
        .unwrap();
    let raw_state = oauth.state.as_str().to_owned();
    assert!(oauth.record.consumed_at.is_none());
    let consumed = store
        .consume_oauth_state(context.owner, server.id, &raw_state)
        .await
        .unwrap()
        .unwrap();
    assert!(consumed.consumed_at.is_some());
    assert!(
        store
            .consume_oauth_state(context.owner, server.id, &raw_state)
            .await
            .unwrap()
            .is_none()
    );

    let token_input = || NewOAuthToken {
        user_id: context.owner,
        server_id: server.id,
        access_token: WriteOnlySecret::from_string("access-canary".to_owned()),
        refresh_token: Some(WriteOnlySecret::from_string("refresh-canary".to_owned())),
        expires_at: None,
    };
    store.put_oauth_token(token_input()).await.unwrap();
    assert!(
        store
            .get_oauth_token(context.owner, server.id)
            .await
            .unwrap()
            .is_some()
    );
    store
        .delete_oauth_token(context.owner, server.id)
        .await
        .unwrap();
    assert!(
        store
            .get_oauth_token(context.owner, server.id)
            .await
            .unwrap()
            .is_none()
    );
    store.put_oauth_token(token_input()).await.unwrap();

    let skill = store
        .write_organization_skill(
            context.org_a,
            context.owner,
            OrganizationSkillWrite::Create(CreateOrganizationSkill {
                schema_version: 1,
                organization_id: context.org_a,
                name: "org-skill".to_owned(),
                description: String::new(),
                content: "instructions".to_owned(),
            }),
        )
        .await
        .unwrap();
    let settings = store
        .upsert_skill_settings(
            context.org_a,
            &UpdateSkillSettings {
                schema_version: 1,
                expected_revision: 0,
                enabled_skill_ids: vec![skill.id],
                default_instructions: "default".to_owned(),
            },
        )
        .await
        .unwrap();
    assert_eq!(settings.revision, 1);
    assert!(
        store
            .upsert_skill_settings(
                context.org_a,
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
            context.org_a,
            &UpdateSkillSettings {
                schema_version: 1,
                expected_revision: 1,
                enabled_skill_ids: vec![skill.id],
                default_instructions: "updated".to_owned(),
            },
        )
        .await
        .unwrap();
    let preference = store
        .upsert_user_skill_preference(
            context.owner,
            context.org_a,
            &UpdateSkillPreference {
                schema_version: 1,
                expected_revision: 0,
                enabled_skill_ids: vec![skill.id],
                instructions: "mine".to_owned(),
            },
        )
        .await
        .unwrap();
    assert_eq!(preference.revision, 1);

    let other_skill = store
        .write_organization_skill(
            context.org_b,
            context.other_user,
            OrganizationSkillWrite::Create(CreateOrganizationSkill {
                schema_version: 1,
                organization_id: context.org_b,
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
                context.owner,
                context.org_a,
                &UpdateSkillPreference {
                    schema_version: 1,
                    expected_revision: 0,
                    enabled_skill_ids: vec![other_skill.id],
                    instructions: "cross tenant".to_owned(),
                },
            )
            .await
            .is_err()
    );
}
