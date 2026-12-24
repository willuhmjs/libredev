use std::sync::Arc;

use libredev_crypto::envelope::Keyring;
use libredev_types::coder_agents::{
    AiProvider, AiProviderType, Chat, ChatMessage, ChatRunStatus, CreateAiProvider, CreateChat,
    CreateChatMessage, CreateMcpServer, McpTransport, WriteOnlySecret,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::security::*;
use super::store::{CoderAgentStore, NewAttachment, NewChatRun, NewOAuthState, NewOAuthToken};
use super::{InMemoryCoderAgentStore, ProviderWrite};

struct Fixture {
    store: Arc<InMemoryCoderAgentStore>,
    keyring: Arc<Keyring>,
    organization: Uuid,
    owner: Uuid,
    provider: AiProvider,
    chat: Chat,
    message: ChatMessage,
}

async fn fixture() -> Fixture {
    let keyring = Arc::new(Keyring::new(1, [7; 32]));
    let store = Arc::new(InMemoryCoderAgentStore::new_shared(Some(keyring.clone())));
    let organization = Uuid::now_v7();
    let owner = Uuid::now_v7();
    store.seed_organization(organization);
    store.seed_membership(owner, organization);
    let workspace = Uuid::now_v7();
    store.seed_workspace(workspace, organization);
    let provider = store
        .write_provider(
            organization,
            owner,
            ProviderWrite::Create(CreateAiProvider {
                schema_version: 1,
                organization_id: organization,
                name: "security-provider".to_owned(),
                provider_type: AiProviderType::OpenaiCompatible,
                base_url: "https://provider.example.com".to_owned(),
                enabled: true,
                model_allowlist: vec!["model-1".to_owned()],
            }),
        )
        .await
        .expect("provider");
    let chat = store
        .create_chat(
            owner,
            &CreateChat {
                schema_version: 1,
                organization_id: organization,
                workspace_id: Some(workspace),
                title: "security-chat".to_owned(),
                provider_id: provider.id,
                model_id: "model-1".to_owned(),
            },
        )
        .await
        .expect("chat");
    let (message, _) = store
        .create_message(
            owner,
            organization,
            chat.id,
            &CreateChatMessage {
                schema_version: 1,
                content: "message".to_owned(),
                attachment_ids: vec![],
                skill_ids: vec![],
            },
        )
        .await
        .expect("message");
    Fixture {
        store,
        keyring,
        organization,
        owner,
        provider,
        chat,
        message,
    }
}

#[tokio::test]
async fn lease_and_attachment_broker_roundtrip_and_redaction() {
    let fixture = fixture().await;
    let broker =
        CoderAgentSecurityBroker::new_shared(fixture.store.clone(), Some(fixture.keyring.clone()));
    let (run, _) = fixture
        .store
        .create_run(
            fixture.organization,
            fixture.chat.id,
            NewChatRun {
                message_id: fixture.message.id,
                idempotency_key: "lease-run".to_owned(),
                provider_id: fixture.provider.id,
                model_id: "model-1".to_owned(),
                status: ChatRunStatus::Running,
                attempts: 1,
                lease_owner: Some(format!("worker_{}", Uuid::now_v7())),
                lease_expires_at: Some(chrono::Utc::now() + chrono::Duration::minutes(5)),
            },
        )
        .await
        .expect("run");
    let lease = broker
        .open_lease(fixture.organization, fixture.chat.id, run.id)
        .await
        .expect("open lease");
    assert_eq!(lease.as_str().len(), OPAQUE_TOKEN_HEX_LEN);
    assert!(!format!("{lease:?}").contains(lease.as_str()));
    let sealed = fixture
        .store
        .lease_for_runtime(fixture.organization, fixture.chat.id, run.id)
        .await
        .expect("sealed lease")
        .expect("lease row");
    assert!(!format!("{sealed:?}").contains("ciphertext\":"));

    let wrong =
        CoderAgentSecurityBroker::with_keyring(fixture.store.clone(), Keyring::new(1, [8; 32]));
    assert!(
        wrong
            .open_lease(fixture.organization, fixture.chat.id, run.id)
            .await
            .is_err()
    );

    let receipt = fixture
        .store
        .create_attachment(
            fixture.owner,
            fixture.organization,
            fixture.chat.id,
            NewAttachment {
                filename: "notes.txt".to_owned(),
                media_type: "text/plain".to_owned(),
                content: WriteOnlyBytes::from_bytes(b"attachment-canary".to_vec()),
            },
        )
        .await
        .expect("attachment");
    assert_eq!(
        receipt.attachment.sha256,
        hex::encode(Sha256::digest(b"attachment-canary"))
    );
    let opened = broker
        .open_attachment(fixture.organization, fixture.chat.id, receipt.attachment.id)
        .await
        .expect("open attachment");
    assert_eq!(opened.as_bytes(), b"attachment-canary");
    assert!(!format!("{opened:?}").contains("attachment-canary"));
    assert!(
        wrong
            .open_attachment(fixture.organization, fixture.chat.id, receipt.attachment.id)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn oauth_and_mcp_broker_roundtrip_and_redaction() {
    let fixture = fixture().await;
    let broker =
        CoderAgentSecurityBroker::new_shared(fixture.store.clone(), Some(fixture.keyring.clone()));
    let server = fixture
        .store
        .write_mcp_server(
            fixture.organization,
            fixture.owner,
            super::McpServerWrite::Create(CreateMcpServer {
                schema_version: 1,
                organization_id: fixture.organization,
                name: "security-mcp".to_owned(),
                url: "https://mcp.example.com".to_owned(),
                transport: McpTransport::StreamableHttp,
                enabled: true,
                timeout_ms: Some(1000),
            }),
        )
        .await
        .expect("MCP server");
    let credential = fixture
        .store
        .put_mcp_credential(
            fixture.organization,
            server.id,
            None,
            0,
            McpCredentialInput {
                label: "headers".to_owned(),
                headers: WriteOnlySecret::from_string(
                    "{\"authorization\":\"Bearer mcp-canary\"}".to_owned(),
                ),
            },
        )
        .await
        .expect("MCP credential");
    let headers = broker
        .open_mcp_credential(fixture.organization, server.id, credential.id)
        .await
        .expect("open MCP credential");
    assert!(headers.as_str().contains("mcp-canary"));
    assert!(!format!("{headers:?}").contains("mcp-canary"));
    let wrong =
        CoderAgentSecurityBroker::with_keyring(fixture.store.clone(), Keyring::new(1, [8; 32]));
    assert!(
        wrong
            .open_mcp_credential(fixture.organization, server.id, credential.id)
            .await
            .is_err()
    );

    let oauth = fixture
        .store
        .put_oauth_state(NewOAuthState {
            user_id: fixture.owner,
            server_id: server.id,
            redirect_uri: "https://app.example.com/callback".to_owned(),
            expires_at: chrono::Utc::now() + chrono::Duration::minutes(5),
        })
        .await
        .expect("OAuth state");
    let raw_state = oauth.state.as_str().to_owned();
    assert_eq!(
        oauth.record.state_hash,
        hex::encode(Sha256::digest(raw_state.as_bytes()))
    );
    assert!(!format!("{oauth:?}").contains(&raw_state));
    let verifier = broker
        .open_pkce(fixture.owner, server.id, &raw_state)
        .await
        .expect("open PKCE");
    assert_eq!(verifier.as_str().len(), OPAQUE_TOKEN_HEX_LEN);
    assert!(!format!("{verifier:?}").contains(verifier.as_str()));
    assert!(
        wrong
            .open_pkce(fixture.owner, server.id, &raw_state)
            .await
            .is_err()
    );
    assert!(
        fixture
            .store
            .consume_oauth_state(fixture.owner, server.id, &raw_state)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        fixture
            .store
            .consume_oauth_state(fixture.owner, server.id, &raw_state)
            .await
            .unwrap()
            .is_none()
    );

    fixture
        .store
        .put_oauth_token(NewOAuthToken {
            user_id: fixture.owner,
            server_id: server.id,
            access_token: WriteOnlySecret::from_string("access-canary".to_owned()),
            refresh_token: Some(WriteOnlySecret::from_string("refresh-canary".to_owned())),
            expires_at: None,
        })
        .await
        .expect("OAuth tokens");
    let tokens = broker
        .open_oauth_tokens(fixture.owner, server.id)
        .await
        .expect("open OAuth tokens");
    assert_eq!(tokens.access_token.as_str(), "access-canary");
    assert_eq!(
        tokens.refresh_token.as_ref().expect("refresh").as_str(),
        "refresh-canary"
    );
    assert!(!format!("{tokens:?}").contains("access-canary"));
    assert!(
        wrong
            .open_oauth_tokens(fixture.owner, server.id)
            .await
            .is_err()
    );
    let metadata = fixture
        .store
        .get_oauth_token(fixture.owner, server.id)
        .await
        .unwrap()
        .expect("metadata");
    assert!(!format!("{metadata:?}").contains("access-canary"));
}
