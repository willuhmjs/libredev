//! Focused in-memory chat route-store contracts. These tests are written for
//! the slice-5 gate but were not run under the gate's no-execution restriction.

use libredev_server::coder_agents::*;
use libredev_types::coder_agents::*;
use uuid::Uuid;

struct Context {
    store: InMemoryCoderAgentStore,
    organization: Uuid,
    other_organization: Uuid,
    owner: Uuid,
    provider: AiProvider,
    workspace: Uuid,
    other_workspace: Uuid,
    chat: Chat,
}

async fn provider(
    store: &InMemoryCoderAgentStore,
    organization: Uuid,
    owner: Uuid,
    name: &str,
    models: Vec<String>,
) -> AiProvider {
    store
        .write_provider(
            organization,
            owner,
            ProviderWrite::Create(CreateAiProvider {
                schema_version: 1,
                organization_id: organization,
                name: name.to_owned(),
                provider_type: AiProviderType::OpenaiCompatible,
                base_url: "https://provider.example.com".to_owned(),
                enabled: true,
                model_allowlist: models,
            }),
        )
        .await
        .expect("provider")
}

async fn chat(
    store: &InMemoryCoderAgentStore,
    organization: Uuid,
    owner: Uuid,
    provider: Uuid,
    workspace: Option<Uuid>,
    title: &str,
) -> Chat {
    store
        .create_chat(
            owner,
            &CreateChat {
                schema_version: 1,
                organization_id: organization,
                workspace_id: workspace,
                title: title.to_owned(),
                provider_id: provider,
                model_id: "model-1".to_owned(),
            },
        )
        .await
        .expect("chat")
}

fn message(content: &str) -> CreateChatMessage {
    CreateChatMessage {
        schema_version: 1,
        content: content.to_owned(),
        attachment_ids: Vec::new(),
        skill_ids: Vec::new(),
    }
}

fn message_patch(revision: u64, content: &str) -> UpdateChatMessage {
    UpdateChatMessage {
        schema_version: 1,
        expected_revision: revision,
        content: Some(content.to_owned()),
        attachment_ids: None,
        skill_ids: None,
    }
}

async fn context() -> Context {
    let store = InMemoryCoderAgentStore::with_keyring(libredev_crypto::envelope::Keyring::new(
        1, [19; 32],
    ));
    let organization = Uuid::now_v7();
    let other_organization = Uuid::now_v7();
    let owner = Uuid::now_v7();
    store.seed_organization(organization);
    store.seed_organization(other_organization);
    store.seed_membership(owner, organization);
    store.seed_membership(owner, other_organization);
    // An empty provider allowlist retains the store lane's unrestricted-model
    // behavior; a non-empty allowlist is enforced by the new chat boundary.
    let provider = provider(&store, organization, owner, "primary", Vec::new()).await;
    let workspace = Uuid::now_v7();
    let other_workspace = Uuid::now_v7();
    store.seed_workspace(workspace, organization);
    store.seed_workspace(other_workspace, organization);
    let chat = chat(
        &store,
        organization,
        owner,
        provider.id,
        Some(workspace),
        "context",
    )
    .await;
    Context {
        store,
        organization,
        other_organization,
        owner,
        provider,
        workspace,
        other_workspace,
        chat,
    }
}

fn ids(items: &[Chat]) -> Vec<Uuid> {
    items.iter().map(|chat| chat.id).collect()
}

#[tokio::test]
async fn chat_and_message_batches_are_bounded_ordered_and_tenant_scoped() {
    let context = context().await;
    let store = &context.store;
    let first = chat(
        store,
        context.organization,
        context.owner,
        context.provider.id,
        Some(context.workspace),
        "first",
    )
    .await;
    let second = chat(
        store,
        context.organization,
        context.owner,
        context.provider.id,
        Some(context.other_workspace),
        "second",
    )
    .await;
    let third = chat(
        store,
        context.organization,
        context.owner,
        context.provider.id,
        Some(context.workspace),
        "third",
    )
    .await;
    assert!(matches!(
        store
            .create_chat(
                context.owner,
                &CreateChat {
                    schema_version: 1,
                    organization_id: context.other_organization,
                    workspace_id: None,
                    title: "wrong-provider-tenant".to_owned(),
                    provider_id: context.provider.id,
                    model_id: "model-1".to_owned(),
                },
            )
            .await,
        Err(StoreError::Isolation)
    ));

    // Create a valid foreign row with its own provider for list isolation.
    let foreign_provider = provider(
        store,
        context.other_organization,
        context.owner,
        "foreign",
        Vec::new(),
    )
    .await;
    let foreign = chat(
        store,
        context.other_organization,
        context.owner,
        foreign_provider.id,
        None,
        "foreign",
    )
    .await;
    assert!(store
        .list_chats_batch(context.organization, None, None, 256)
        .await
        .expect("org chats")
        .iter()
        .all(|chat| chat.id != foreign.id));

    let mut all = store
        .list_chats_batch(context.organization, None, None, 256)
        .await
        .expect("all chats");
    all.sort_by(|left, right| {
        left.created_at
            .cmp(&right.created_at)
            .then_with(|| left.id.cmp(&right.id))
    });
    assert_eq!(all.len(), 4);
    let first_page = store
        .list_chats_batch(context.organization, None, None, 2)
        .await
        .expect("first page");
    assert_eq!(ids(&first_page), ids(&all[..2]));
    let cursor = ChatCursor::from(&first_page[1]);
    let second_page = store
        .list_chats_batch(context.organization, None, Some(cursor), 2)
        .await
        .expect("second page");
    assert_eq!(ids(&second_page), ids(&all[2..]));
    assert!(
        store
            .list_chats_batch(context.organization, None, None, 0)
            .await
            .is_err()
    );
    assert!(
        store
            .list_chats_batch(context.organization, None, None, 257)
            .await
            .is_err()
    );

    let workspace_rows = store
        .list_chats_batch(
            context.organization,
            Some(context.workspace),
            None,
            256,
        )
        .await
        .expect("workspace chats");
    assert!(workspace_rows
        .iter()
        .all(|chat| chat.workspace_id == Some(context.workspace)));
    assert!(workspace_rows.iter().any(|chat| chat.id == first.id));
    assert!(workspace_rows.iter().any(|chat| chat.id == third.id));
    assert!(!workspace_rows.iter().any(|chat| chat.id == second.id));

    for (index, content) in ["one", "two", "three"].into_iter().enumerate() {
        let (created, event) = store
            .create_message(
                context.owner,
                context.organization,
                context.chat.id,
                &message(content),
            )
            .await
            .expect("message");
        assert_eq!(created.message_number, index as u64 + 1);
        assert_eq!(event.id, index as u64 + 1);
    }
    let first_messages = store
        .list_messages_batch(context.organization, context.chat.id, None, 2)
        .await
        .expect("first messages");
    assert_eq!(first_messages.len(), 2);
    assert_eq!(first_messages[0].content, "one");
    assert_eq!(first_messages[1].content, "two");
    let remaining = store
        .list_messages_batch(
            context.organization,
            context.chat.id,
            Some(first_messages[1].message_number),
            2,
        )
        .await
        .expect("remaining messages");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].content, "three");
    assert!(
        store
            .list_messages_batch(context.organization, context.chat.id, None, 0)
            .await
            .is_err()
    );
    assert!(
        store
            .list_messages_batch(context.organization, context.chat.id, None, 257)
            .await
            .is_err()
    );
    assert!(
        store
            .list_messages_batch(
                context.organization,
                context.chat.id,
                Some(u64::MAX),
                2,
            )
            .await
            .is_err()
    );
    assert!(matches!(
        store
            .list_messages_batch(context.other_organization, context.chat.id, None, 2)
            .await,
        Err(StoreError::NotFound)
    ));

    let duplicate_id = Uuid::now_v7();
    let invalid_messages = vec![
        message(""),
        message(&"x".repeat(65_537)),
        CreateChatMessage {
            attachment_ids: vec![duplicate_id, duplicate_id],
            ..message("duplicates")
        },
        CreateChatMessage {
            attachment_ids: vec![Uuid::nil()],
            ..message("nil")
        },
    ];
    for invalid in invalid_messages {
        assert!(matches!(
            store
                .create_message(
                    context.owner,
                    context.organization,
                    context.chat.id,
                    &invalid,
                )
                .await,
            Err(StoreError::Invalid(_))
        ));
    }
    assert_eq!(
        store
            .list_messages(context.organization, context.chat.id)
            .await
            .expect("live messages")
            .len(),
        3
    );

    // A keyset position remains usable after its row is soft-deleted. This is
    // deliberately last because the arbitrary first row may be the context chat.
    let deleted_cursor = ChatCursor::from(&first_page[0]);
    store
        .delete_chat(context.organization, first_page[0].id, 1)
        .await
        .expect("delete cursor row");
    let after_delete = store
        .list_chats_batch(context.organization, None, Some(deleted_cursor), 256)
        .await
        .expect("after deleted cursor");
    assert!(!after_delete.iter().any(|chat| chat.id == first_page[0].id));
    assert!(after_delete.iter().any(|chat| chat.id == first_page[1].id));
}

#[tokio::test]
async fn chat_model_acl_and_message_edit_guards_hold_at_the_store_boundary() {
    let context = context().await;
    let store = &context.store;
    let restricted = provider(
        store,
        context.organization,
        context.owner,
        "restricted",
        vec!["allowed".to_owned()],
    )
    .await;
    assert!(matches!(
        store
            .create_chat(
                context.owner,
                &CreateChat {
                    schema_version: 1,
                    organization_id: context.organization,
                    workspace_id: None,
                    title: "bad model".to_owned(),
                    provider_id: restricted.id,
                    model_id: "denied".to_owned(),
                },
            )
            .await,
        Err(StoreError::Invalid(_))
    ));
    assert!(
        store
            .create_chat(
                context.owner,
                &CreateChat {
                    schema_version: 1,
                    organization_id: context.organization,
                    workspace_id: None,
                    title: "empty allowlist remains unrestricted".to_owned(),
                    provider_id: context.provider.id,
                    model_id: "any-model".to_owned(),
                },
            )
            .await
            .is_ok()
    );

    let (created, _) = store
        .create_message(
            context.owner,
            context.organization,
            context.chat.id,
            &message("before"),
        )
        .await
        .expect("message");
    assert!(matches!(
        store
            .update_message(
                context.owner,
                context.organization,
                context.chat.id,
                created.id,
                &message_patch(0, "stale"),
            )
            .await,
        Err(StoreError::RevisionConflict {
            expected: 0,
            actual: 1
        })
    ));
    let (edited, _) = store
        .update_message(
            context.owner,
            context.organization,
            context.chat.id,
            created.id,
            &message_patch(1, "edited"),
        )
        .await
        .expect("edit");
    assert_eq!(edited.revision, 2);

    let (run, _) = store
        .create_run(
            context.organization,
            context.chat.id,
            NewChatRun {
                message_id: created.id,
                idempotency_key: "active-edit-guard".to_owned(),
                provider_id: context.provider.id,
                model_id: "model-1".to_owned(),
                status: ChatRunStatus::Queued,
                attempts: 0,
                lease_owner: None,
                lease_expires_at: None,
            },
        )
        .await
        .expect("active run");
    assert!(matches!(
        store
            .update_message(
                context.owner,
                context.organization,
                context.chat.id,
                created.id,
                &message_patch(2, "blocked"),
            )
            .await,
        Err(StoreError::ActiveRun)
    ));
    store
        .finish_run(
            context.organization,
            context.chat.id,
            run.id,
            ChatRunStatus::Succeeded,
            None,
        )
        .await
        .expect("finish run");
    let (edited, _) = store
        .update_message(
            context.owner,
            context.organization,
            context.chat.id,
            created.id,
            &message_patch(2, "after run"),
        )
        .await
        .expect("edit after run");
    assert_eq!(edited.revision, 3);

    let mut invalid_acl = ChatAclMutation {
        schema_version: 1,
        expected_revision: context.chat.revision,
        acl: AclMutation {
            user_grants: vec![AclMutationGrant {
                principal_id: Uuid::now_v7(),
                actions: vec!["share".to_owned()],
            }],
            group_grants: Vec::new(),
        },
    };
    assert!(matches!(
        store
            .set_chat_acl(context.organization, context.chat.id, &invalid_acl)
            .await,
        Err(StoreError::Invalid(_))
    ));
    invalid_acl.acl.user_grants[0].actions = vec!["read".to_owned(), "read".to_owned()];
    assert!(matches!(
        store
            .set_chat_acl(context.organization, context.chat.id, &invalid_acl)
            .await,
        Err(StoreError::Invalid(_))
    ));
    assert!(
        store
            .get_chat_acl(context.other_organization, context.chat.id)
            .await
            .expect("cross-org ACL")
            .is_none()
    );
}
