//! Focused configuration contracts for the shared versioned envelope ring.
//! These tests are written for a later approved test lane; gate 157 did not
//! execute them.

use libredev_config::{
    ConfigLoader, Deployment, EnvelopeKeyringConfig, EnvelopeKeyringError, SecretKey,
    SecretString, ServerConfig,
};

fn hex(byte: &str) -> String {
    byte.repeat(32)
}

fn ring_json(active_version: u32, active_key: &str, retained: &[(u32, &str)]) -> String {
    let retained = retained
        .iter()
        .map(|(version, key)| format!(r#"{{"version":{version},"key":"{key}"}}"#))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"active":{{"version":{active_version},"key":"{active_key}"}},"retained":[{retained}]}}"#
    )
}

#[test]
fn legacy_root_is_unchanged_and_explicit_v2_v1_loads_with_redaction() {
    let root = hex("11");
    let active = hex("22");
    let legacy = ConfigLoader::new()
        .env("LIBREDEV_SECRET_KEY", &root)
        .load()
        .expect("legacy root config");
    assert!(
        !legacy.envelope_keyring.is_configured(),
        "root-only config must not invent explicit rotation"
    );

    let raw = ring_json(2, &active, &[(1, &root)]);
    let resolved = ConfigLoader::new()
        .env("LIBREDEV_SECRET_KEY", &root)
        .env("LIBREDEV_ENVELOPE_KEYRING", &raw)
        .resolve()
        .expect("explicit ring config");
    let config = &resolved.config;
    let configured = config.envelope_keyring.active.as_ref().expect("active");
    assert_eq!(configured.version, 2);
    assert_eq!(configured.key.reveal(), &[0x22; 32]);
    assert_eq!(config.envelope_keyring.retained.len(), 1);
    assert_eq!(config.envelope_keyring.retained[0].version, 1);
    assert_eq!(
        config.envelope_keyring.retained[0].key.reveal(),
        &[0x11; 32]
    );

    let debug = format!("{config:?}");
    let toml = config.to_toml_string().expect("render config");
    let provenance = resolved.debug_options();
    for surface in [&debug, &toml, &provenance] {
        assert!(!surface.contains(root.as_str()), "root leaked into {surface}");
        assert!(!surface.contains(active.as_str()), "active key leaked into {surface}");
        assert!(!surface.contains(raw.as_str()), "JSON secret leaked into {surface}");
    }
    assert!(debug.contains("SecretKey(\"***\")"), "{debug}");
    assert!(!toml.contains("secret_key"), "{toml}");
    assert!(!toml.contains("envelope_keyring"), "{toml}");
    assert!(
        ServerConfig::from_toml_str(&format!("envelope_keyring = '{raw}'"), None).is_err(),
        "key material must not become a TOML config surface"
    );
}

#[test]
fn missing_zero_duplicate_and_unrepresentable_versions_fail_honestly() {
    let root = hex("11");
    let active = hex("22");

    assert!(matches!(
        EnvelopeKeyringConfig::parse(r#"{"retained":[]}"#),
        Err(EnvelopeKeyringError::MissingActiveKey)
    ));
    let missing_version = format!(r#"{{"active":{{"key":"{active}"}}}}"#);
    let missing_version_error =
        EnvelopeKeyringConfig::parse(&missing_version).expect_err("missing version must fail");
    assert!(matches!(
        &missing_version_error,
        EnvelopeKeyringError::InvalidShape
    ));
    assert!(!missing_version_error.to_string().contains(active.as_str()));
    assert!(matches!(
        EnvelopeKeyringConfig::parse(r#"{"active":{"version":2}}"#),
        Err(EnvelopeKeyringError::InvalidShape)
    ));
    assert!(matches!(
        EnvelopeKeyringConfig::parse(&ring_json(0, &active, &[])),
        Err(EnvelopeKeyringError::InvalidVersion(0))
    ));
    assert!(matches!(
        EnvelopeKeyringConfig::parse(&ring_json(2, &active, &[(2, &root)])),
        Err(EnvelopeKeyringError::DuplicateVersion(2))
    ));
    assert!(matches!(
        EnvelopeKeyringConfig::parse(&ring_json(
            3,
            &active,
            &[(1, &root), (1, &root)],
        )),
        Err(EnvelopeKeyringError::DuplicateVersion(1))
    ));
    assert!(matches!(
        EnvelopeKeyringConfig::parse(&ring_json(2_147_483_648, &active, &[])),
        Err(EnvelopeKeyringError::InvalidVersion(2_147_483_648))
    ));

    let malformed = ring_json(2, "not-a-key", &[]);
    let error = EnvelopeKeyringConfig::parse(&malformed).expect_err("bad key must fail");
    assert!(matches!(&error, EnvelopeKeyringError::InvalidKey(_)));
    assert!(!error.to_string().contains("not-a-key"));
    assert!(!error.to_string().contains(active.as_str()));
}

#[test]
fn direct_secret_parse_errors_are_redacted() {
    let error = ConfigLoader::new()
        .env(
            "LIBREDEV_ENVELOPE_KEYRING",
            ring_json(2, "not-a-key", &[]),
        )
        .load()
        .expect_err("invalid direct secret must fail")
        .to_string();
    assert!(error.contains("LIBREDEV_ENVELOPE_KEYRING"), "{error}");
    assert!(error.contains("<redacted>"), "{error}");
    assert!(!error.contains("not-a-key"), "{error}");
}

#[cfg(unix)]
#[test]
fn envelope_keyring_file_loads_only_with_restricted_permissions() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = hex("11");
    let active = hex("22");
    let raw = ring_json(2, &active, &[(1, &root)]);
    let file = tempfile::NamedTempFile::new().expect("secret temp file");
    std::fs::write(file.path(), &raw).expect("write ring JSON");
    std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o600))
        .expect("restrict ring file");

    let config = ConfigLoader::new()
        .env("LIBREDEV_SECRET_KEY", &root)
        .env(
            "LIBREDEV_ENVELOPE_KEYRING_FILE",
            file.path().to_str().expect("utf-8 path"),
        )
        .load()
        .expect("restricted ring file loads");
    assert_eq!(
        config
            .envelope_keyring
            .active
            .as_ref()
            .expect("active")
            .version,
        2
    );

    std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o644))
        .expect("open ring file permissions");
    let error = ConfigLoader::new()
        .env("LIBREDEV_SECRET_KEY", &root)
        .env(
            "LIBREDEV_ENVELOPE_KEYRING_FILE",
            file.path().to_str().expect("utf-8 path"),
        )
        .load()
        .expect_err("group/other-readable ring file must fail")
        .to_string();
    assert!(error.contains("chmod 0600"), "{error}");
    assert!(!error.contains(root.as_str()), "{error}");
    assert!(!error.contains(active.as_str()), "{error}");
}

#[test]
fn explicit_ring_validation_still_requires_the_legacy_root() {
    let root = hex("11");
    let active = hex("22");
    let mut config = Deployment {
        envelope_keyring: EnvelopeKeyringConfig::parse(&ring_json(
            2,
            &active,
            &[(1, &root)],
        ))
        .expect("valid explicit ring"),
        ..Deployment::default()
    };
    config.postgres.url = Some(SecretString::new("postgres://db.internal/libredev"));

    let error = config
        .validate()
        .expect_err("explicit ring without legacy root must fail")
        .to_string();
    assert!(error.contains("secret_key"), "{error}");
    assert!(!error.contains(root.as_str()), "{error}");
    assert!(!error.contains(active.as_str()), "{error}");

    config.secret_key = Some(SecretKey::parse(&root).expect("legacy root"));
    config.validate().expect("root + explicit ring validates");
}
