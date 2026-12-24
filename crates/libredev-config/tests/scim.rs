//! SCIM provisioning configuration: header-authenticated activation,
//! secret redaction, TOML/env/flag precedence, and the validation rules
//! that keep an unconfigured deployment from mounting a keyless directory.

use libredev_config::{ConfigLoader, Deployment, ServerConfig};

const SCIM_KEY: &str = "scim-shared-S3CRET-token";

fn loader() -> ConfigLoader {
    ConfigLoader::new().env(
        "LIBREDEV_PG_CONNECTION_URL",
        "postgresql://localhost/libredev",
    )
}

#[test]
fn scim_defaults_to_disabled() {
    let resolved = loader().resolve_validated().expect("defaults validate");
    assert!(
        resolved.config.scim.is_none(),
        "no [scim] section means disabled"
    );
}

#[test]
fn scim_env_config_loads_the_header_authenticated_surface() {
    let resolved = loader()
        .env("LIBREDEV_SCIM_API_KEY", SCIM_KEY)
        .env("LIBREDEV_SCIM_AUTH_HEADER", "X-Scim-Token")
        .env("LIBREDEV_SCIM_ORGANIZATION", "engineering")
        .env("LIBREDEV_SCIM_USERNAME_ATTRIBUTE", "externalId")
        .resolve_validated()
        .expect("valid SCIM config");
    let scim = resolved.config.scim.as_ref().expect("SCIM section");
    assert_eq!(scim.api_key.reveal(), SCIM_KEY);
    assert_eq!(scim.auth_header, "X-Scim-Token");
    assert_eq!(scim.organization.as_deref(), Some("engineering"));
    assert_eq!(scim.username_attribute.as_deref(), Some("externalId"));
}

#[test]
fn scim_secret_never_leaks_debug_json_or_rendered_toml() {
    let resolved = loader()
        .env("LIBREDEV_SCIM_API_KEY", SCIM_KEY)
        .resolve_validated()
        .expect("validated");
    let debug = format!("{:?}", resolved.config);
    let json = serde_json::to_string(&resolved.config).expect("serialize");
    let toml = resolved.config.to_toml_string().expect("render");
    for rendered in [debug, json, toml] {
        assert!(
            !rendered.contains(SCIM_KEY),
            "SCIM api key leaked: {rendered}"
        );
    }
}

#[test]
fn scim_toml_section_round_trips_and_rejects_unknown_keys() {
    let config = ServerConfig::from_toml_str(
        &format!(
            "[scim]\napi_key = \"{SCIM_KEY}\"\nauth_header = \"Authorization\"\norganization = \"default\"\n"
        ),
        None,
    )
    .expect("toml parses");
    let scim = config.scim.as_ref().expect("section present");
    assert_eq!(scim.api_key.reveal(), SCIM_KEY);
    assert_eq!(scim.auth_header, "Authorization");
    assert_eq!(scim.organization.as_deref(), Some("default"));
    // Defaults fill the untouched keys, like every other section.
    assert_eq!(scim.username_attribute, None);

    let error = ServerConfig::from_toml_str("[scim]\nnope = 1\n", None)
        .expect_err("unknown key inside [scim] is rejected");
    assert!(
        format!("{error:?}").contains("scim.nope"),
        "error names the offending key: {error:?}"
    );
}

#[test]
fn scim_api_key_file_wins_from_the_secret_file_env() {
    use std::os::unix::fs::PermissionsExt as _;

    let file = tempfile::NamedTempFile::new().expect("temp file");
    std::fs::write(file.path(), format!("{SCIM_KEY}\n")).expect("write key");
    std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o600))
        .expect("secret permissions");
    let resolved = loader()
        .env("LIBREDEV_SCIM_API_KEY_FILE", file.path().to_string_lossy())
        .resolve_validated()
        .expect("key file");
    assert_eq!(
        resolved.config.scim.expect("section").api_key.reveal(),
        SCIM_KEY,
        "the _FILE value is read and trimmed"
    );
}

#[test]
fn flags_beat_env_for_the_scim_knobs() {
    let resolved = loader()
        .env("LIBREDEV_SCIM_API_KEY", "env-side-key")
        .env("LIBREDEV_SCIM_AUTH_HEADER", "X-Env-Header")
        .flag("scim-api-key", "flag-side-key")
        .flag("scim-auth-header", "X-Flag-Header")
        .resolve_validated()
        .expect("precedence");
    let scim = resolved.config.scim.as_ref().expect("section");
    assert_eq!(scim.api_key.reveal(), "flag-side-key");
    assert_eq!(scim.auth_header, "X-Flag-Header");
}

#[test]
fn an_empty_api_key_fails_validation_before_boot() {
    let config = ServerConfig::from_toml_str("[scim]\nauth_header = \"Authorization\"\n", None)
        .expect("toml parses");
    let error = config.validate().expect_err("keyless [scim] is invalid");
    let text = error.to_string();
    assert!(
        text.contains("scim.api_key is required"),
        "problem names the knob: {text}"
    );
}

#[test]
fn malformed_scim_knob_values_fail_validation() {
    let bad_header = Deployment {
        scim: Some(libredev_config::ScimConfig {
            api_key: libredev_config::SecretString::new(SCIM_KEY),
            auth_header: "X Bad Header".to_owned(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let error = bad_header.validate().expect_err("header name is invalid");
    assert!(error.to_string().contains("scim.auth_header"));

    let bad_attribute = Deployment {
        scim: Some(libredev_config::ScimConfig {
            api_key: libredev_config::SecretString::new(SCIM_KEY),
            username_attribute: Some("groups.members".to_owned()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let error = bad_attribute
        .validate()
        .expect_err("attribute path is not supported");
    assert!(error.to_string().contains("scim.username_attribute"));

    let bad_org = Deployment {
        scim: Some(libredev_config::ScimConfig {
            api_key: libredev_config::SecretString::new(SCIM_KEY),
            organization: Some("   ".to_owned()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let error = bad_org.validate().expect_err("blank organization");
    assert!(error.to_string().contains("scim.organization"));
}

#[test]
fn a_configured_scim_section_validates() {
    let config = Deployment {
        postgres: libredev_config::PostgresConfig {
            url: Some(libredev_config::SecretString::new(
                "postgresql://localhost/libredev",
            )),
            ..Default::default()
        },
        scim: Some(libredev_config::ScimConfig {
            api_key: libredev_config::SecretString::new(SCIM_KEY),
            auth_header: "X-Okta-Scim-Token".to_owned(),
            organization: Some("default".to_owned()),
            username_attribute: Some("name.givenName".to_owned()),
        }),
        ..Default::default()
    };
    config.validate().expect("valid SCIM deployment");
}
