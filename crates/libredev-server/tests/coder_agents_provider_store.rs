//! Focused in-memory store contracts for provider metadata and sealed rows.

use std::sync::Arc;

use libredev_server::coder_agents::*;
use libredev_types::coder_agents::*;
use uuid::Uuid;

async fn provider(
    store: &InMemoryCoderAgentStore,
    organization: Uuid,
    owner: Uuid,
    name: &str,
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
                base_url: "https://provider.example.com/v1".to_owned(),
                enabled: true,
                model_allowlist: vec!["model-a".to_owned(), "model-b".to_owned()],
            }),
        )
        .await
        .expect("create provider")
}

fn encrypted(row_id: Uuid, marker: u8) -> EncryptedCredential {
    EncryptedCredential {
        row_id: Some(row_id),
        kind: "api_key".to_owned(),
        label: "primary".to_owned(),
        ciphertext: vec![marker, marker + 1, marker + 2],
        key_version: 1,
    }
}

#[tokio::test]
async fn provider_and_personal_lists_preserve_tenant_and_owner_boundaries() {
    let store = Arc::new(InMemoryCoderAgentStore::new());
    let organization_a = Uuid::now_v7();
    let organization_b = Uuid::now_v7();
    let owner = Uuid::now_v7();
    let other = Uuid::now_v7();
    store.seed_organization(organization_a);
    store.seed_organization(organization_b);
    store.seed_membership(owner, organization_a);
    store.seed_membership(other, organization_b);
    let provider_a = provider(&store, organization_a, owner, "provider-a").await;
    let provider_b = provider(&store, organization_b, other, "provider-b").await;

    assert_eq!(store.list_providers(organization_a).await.unwrap().len(), 1);
    assert_eq!(store.list_providers(organization_b).await.unwrap().len(), 1);
    assert!(
        store
            .get_provider(organization_b, provider_a.id)
            .await
            .unwrap()
            .is_none()
    );
    let listed = store.list_providers(organization_a).await.unwrap();
    assert_eq!(listed[0].models.len(), 2);
    assert_eq!(listed[0].models[0].provider_id, provider_a.id);

    let organization_row = Uuid::now_v7();
    let organization_credential = store
        .put_provider_credential(
            organization_a,
            provider_a.id,
            None,
            0,
            encrypted(organization_row, 10),
        )
        .await
        .unwrap();
    assert_eq!(organization_credential.id, organization_row);
    let provider_with_metadata = store
        .get_provider(organization_a, provider_a.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(provider_with_metadata.credentials.len(), 1);
    assert_eq!(provider_with_metadata.credentials[0].revision, 1);
    assert!(!format!("{provider_with_metadata:?}").contains("ciphertext"));

    let owner_row = Uuid::now_v7();
    store
        .put_user_provider_credential(
            owner,
            organization_a,
            provider_a.id,
            0,
            encrypted(owner_row, 20),
        )
        .await
        .unwrap();
    let other_row = Uuid::now_v7();
    // Seed the other user's membership in A as well, solely to make the
    // personal-row isolation assertion independent of membership checks.
    store.seed_membership(other, organization_a);
    store
        .put_user_provider_credential(
            other,
            organization_a,
            provider_a.id,
            0,
            encrypted(other_row, 30),
        )
        .await
        .unwrap();
    let owner_list = store.list_user_provider_credentials(owner).await.unwrap();
    let other_list = store.list_user_provider_credentials(other).await.unwrap();
    assert_eq!(owner_list.len(), 1);
    assert_eq!(other_list.len(), 1);
    assert_eq!(owner_list[0].user_id, owner);
    assert_eq!(other_list[0].user_id, other);
    assert!(owner_list[0].id != other_list[0].id);
    assert!(
        store
            .get_user_provider_credential(other, organization_b, provider_a.id)
            .await
            .unwrap()
            .is_none()
    );

    let selected = store
        .user_provider_credential_for_runtime(owner, organization_a, provider_a.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(selected.record().user_id, Some(owner));
    assert_eq!(selected.record().id, owner_row);
    assert!(!format!("{selected:?}").contains("[20, 21, 22]"));
    assert!(
        store
            .user_provider_credential_for_runtime(other, organization_b, provider_a.id)
            .await
            .unwrap()
            .is_none()
    );
    let organization_selected = store
        .provider_credential_for_runtime(organization_a, provider_a.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(organization_selected.record().id, organization_row);
    assert!(
        store
            .provider_credential_for_runtime(organization_b, provider_a.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(provider_b.id != provider_a.id);
}

#[tokio::test]
async fn provider_configuration_is_validated_at_the_store_boundary() {
    let store = InMemoryCoderAgentStore::new();
    let organization = Uuid::now_v7();
    let owner = Uuid::now_v7();
    store.seed_organization(organization);
    store.seed_membership(owner, organization);
    for (provider_type, base_url, models) in [
        (
            AiProviderType::OpenaiCompatible,
            "http://provider.example.com/v1",
            vec!["model".to_owned()],
        ),
        (
            AiProviderType::OpenaiCompatible,
            "https://user:pass@provider.example.com/v1",
            vec!["model".to_owned()],
        ),
        (
            AiProviderType::OpenaiCompatible,
            "https://127.0.0.1/v1",
            vec!["model".to_owned()],
        ),
        (
            AiProviderType::OpenaiCompatible,
            "https://[::ffff:127.0.0.1]/v1",
            vec!["model".to_owned()],
        ),
        (
            AiProviderType::OpenaiCompatible,
            "https://localhost./v1",
            vec!["model".to_owned()],
        ),
        (
            AiProviderType::Unknown,
            "https://provider.example.com/v1",
            vec!["model".to_owned()],
        ),
        (
            AiProviderType::OpenaiCompatible,
            "https://provider.example.com/v1",
            vec!["model".to_owned(), "model".to_owned()],
        ),
    ] {
        let result = store
            .write_provider(
                organization,
                owner,
                ProviderWrite::Create(CreateAiProvider {
                    schema_version: 1,
                    organization_id: organization,
                    name: "invalid".to_owned(),
                    provider_type,
                    base_url: base_url.to_owned(),
                    enabled: true,
                    model_allowlist: models,
                }),
            )
            .await;
        assert!(matches!(result, Err(StoreError::Invalid(_))), "{result:?}");
    }
    assert_eq!(
        store.list_providers(organization).await.unwrap(),
        Vec::new()
    );
}
