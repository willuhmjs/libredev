//! Focused in-memory store contracts for provider metadata and sealed rows.

use std::{collections::BTreeSet, sync::Arc};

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

#[tokio::test]
async fn provider_keyset_batches_cover_first_middle_last_and_empty_pages() {
    let store = InMemoryCoderAgentStore::new();
    let organization = Uuid::now_v7();
    let empty_organization = Uuid::now_v7();
    let owner = Uuid::now_v7();
    store.seed_organization(organization);
    store.seed_organization(empty_organization);
    store.seed_membership(owner, organization);
    store.seed_membership(owner, empty_organization);
    for name in ["provider-a", "provider-b", "provider-c", "provider-d", "provider-e"] {
        provider(&store, organization, owner, name).await;
    }

    let all = store.list_providers(organization).await.unwrap();
    let expected: Vec<Uuid> = all.iter().map(|provider| provider.id).collect();
    let first = store
        .list_providers_batch(organization, None, 2)
        .await
        .unwrap();
    assert_eq!(
        first.iter().map(|provider| provider.id).collect::<Vec<_>>(),
        expected[..2].to_vec()
    );
    let middle = store
        .list_providers_batch(
            organization,
            Some(ProviderCursor::from(first.last().expect("first page row"))),
            2,
        )
        .await
        .unwrap();
    assert_eq!(
        middle
            .iter()
            .map(|provider| provider.id)
            .collect::<Vec<_>>(),
        expected[2..4].to_vec()
    );
    let last = store
        .list_providers_batch(
            organization,
            Some(ProviderCursor::from(middle.last().expect("middle page row"))),
            2,
        )
        .await
        .unwrap();
    assert_eq!(
        last.iter().map(|provider| provider.id).collect::<Vec<_>>(),
        expected[4..].to_vec()
    );
    assert!(
        store
            .list_providers_batch(
                organization,
                Some(ProviderCursor::from(last.last().expect("last page row"))),
                2,
            )
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .list_providers_batch(empty_organization, None, 2)
            .await
            .unwrap()
            .is_empty()
    );

    for limit in [0, 257, usize::MAX] {
        assert!(matches!(
            store
                .list_providers_batch(organization, None, limit)
                .await,
            Err(StoreError::Invalid(_))
        ));
    }
}

#[tokio::test]
async fn provider_keyset_position_survives_cursor_row_delete_and_later_insert() {
    let store = InMemoryCoderAgentStore::new();
    let organization = Uuid::now_v7();
    let owner = Uuid::now_v7();
    store.seed_organization(organization);
    store.seed_membership(owner, organization);
    for name in ["provider-a", "provider-b", "provider-c", "provider-d"] {
        provider(&store, organization, owner, name).await;
    }
    let first = store
        .list_providers_batch(organization, None, 2)
        .await
        .unwrap();
    let cursor = ProviderCursor::from(first.last().expect("cursor row"));

    store
        .write_provider(
            organization,
            owner,
            ProviderWrite::Delete {
                id: cursor.id,
                expected_revision: first.last().expect("cursor row").revision,
            },
        )
        .await
        .expect("delete cursor row after issuing its position");
    let inserted = provider(&store, organization, owner, "provider-e").await;

    let mut remaining = Vec::new();
    let mut after = Some(cursor);
    loop {
        let batch = store
            .list_providers_batch(organization, after, 2)
            .await
            .unwrap();
        let batch_len = batch.len();
        let Some(last) = batch.last() else {
            break;
        };
        after = Some(ProviderCursor::from(last));
        remaining.extend(batch.into_iter().map(|provider| provider.id));
        if batch_len < 2 {
            break;
        }
    }

    let expected: Vec<Uuid> = store
        .list_providers(organization)
        .await
        .unwrap()
        .iter()
        .filter(|provider| {
            (provider.created_at, provider.id) > (cursor.created_at, cursor.id)
        })
        .map(|provider| provider.id)
        .collect();
    assert_eq!(remaining, expected);
    assert_eq!(
        remaining.contains(&inserted.id),
        (inserted.created_at, inserted.id) > (cursor.created_at, cursor.id)
    );
    assert!(!remaining.contains(&cursor.id));
    assert!(!remaining.contains(&first[0].id));
    assert_eq!(remaining.iter().collect::<BTreeSet<_>>().len(), remaining.len());
}
