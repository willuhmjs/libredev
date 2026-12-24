use libredev_config::{ConfigLoader, Deployment, SecretString, WebpushConfig};

const PRIVATE: &str = "vapid-private-test-secret";
const PUBLIC: &str = "vapid-public-test-key";

fn loader() -> ConfigLoader {
    ConfigLoader::new()
        .env(
            "LIBREDEV_PG_CONNECTION_URL",
            "postgresql://localhost/libredev",
        )
        .env("LIBREDEV_WEBPUSH_VAPID_PUBLIC_KEY", PUBLIC)
        .env("LIBREDEV_WEBPUSH_VAPID_PRIVATE_KEY", PRIVATE)
        .env("LIBREDEV_WEBPUSH_VAPID_SUBJECT", "mailto:push@example.com")
}

#[test]
fn webpush_env_config_loads_and_redacts_private_key() {
    let resolved = loader().resolve_validated().expect("valid Web Push config");
    let webpush = resolved.config.webpush.as_ref().expect("Web Push section");
    assert_eq!(webpush.vapid_public_key, PUBLIC);
    assert_eq!(webpush.vapid_private_key.reveal(), PRIVATE);
    assert_eq!(
        webpush.vapid_subject.as_deref(),
        Some("mailto:push@example.com")
    );

    let debug = format!("{:?}", resolved.config);
    let json = serde_json::to_string(&resolved.config).expect("serialize config");
    let toml = resolved.config.to_toml_string().expect("render config");
    for rendered in [debug, json, toml] {
        assert!(
            !rendered.contains(PRIVATE),
            "private VAPID key leaked: {rendered}"
        );
        assert!(rendered.contains("***") || !rendered.contains("vapid_private_key"));
    }
}

#[test]
fn webpush_private_key_file_is_supported_with_secret_permissions() {
    use std::os::unix::fs::PermissionsExt as _;

    let file = tempfile::NamedTempFile::new().expect("temp file");
    std::fs::write(file.path(), PRIVATE).expect("write key");
    std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o600))
        .expect("secret permissions");
    let resolved = ConfigLoader::new()
        .env(
            "LIBREDEV_PG_CONNECTION_URL",
            "postgresql://localhost/libredev",
        )
        .env("LIBREDEV_WEBPUSH_VAPID_PUBLIC_KEY", PUBLIC)
        .env(
            "LIBREDEV_WEBPUSH_VAPID_PRIVATE_KEY_FILE",
            file.path().to_string_lossy(),
        )
        .resolve_validated()
        .expect("key file");
    assert_eq!(
        resolved
            .config
            .webpush
            .expect("section")
            .vapid_private_key
            .reveal(),
        PRIVATE
    );
}

#[test]
fn webpush_requires_a_complete_keypair_and_valid_contact() {
    let missing_private = Deployment {
        webpush: Some(WebpushConfig {
            vapid_public_key: PUBLIC.to_owned(),
            ..WebpushConfig::default()
        }),
        ..Deployment::default()
    };
    assert!(missing_private.validate().is_err());

    let bad_subject = Deployment {
        postgres: libredev_config::PostgresConfig {
            url: Some(SecretString::new("postgresql://localhost/libredev")),
            ..libredev_config::PostgresConfig::default()
        },
        webpush: Some(WebpushConfig {
            vapid_public_key: PUBLIC.to_owned(),
            vapid_private_key: SecretString::new(PRIVATE),
            vapid_subject: Some("http://insecure.example.com".to_owned()),
        }),
        ..Deployment::default()
    };
    let error = bad_subject.validate().expect_err("insecure subject");
    assert!(error.to_string().contains("webpush.vapid_subject"));
    assert!(!error.to_string().contains(PRIVATE));
}
