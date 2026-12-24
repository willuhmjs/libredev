//! Spec 18 §6 hardening gate: configuration secrets are redacted in
//! `Debug` output and in the rendered TOML (item 10, spec 17 redaction).
//!
//! Driven from the real composition-root type: every secret knob the
//! spec names must be covered through the object that holds them in
//! production (`Deployment` = `ServerConfig`).

use libredev_config::{
    AuditConfig, AuditWebhookConfig, Deployment, OidcConfig, SecretKey, SecretString, SmtpConfig,
};

const POSTGRES_URL: &str = "postgres://svc:hunter2-pg@db.internal:5432/libredev";
const CLIENT_SECRET: &str = "oidc-client-secret-S3CRET";
const SETUP_TOKEN: &str = "ldv_setup_T0KEN_PLAINTEXT";
const PSK: &str = "provisioner-psk-S3CRET";
const SMTP_PASSWORD: &str = "smtp-pass-S3CRET";
const ROOT_KEY_HEX: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
const AUDIT_WEBHOOK_ENDPOINT: &str = "https://siem.example/hook?token=audit-endpoint-T0KEN";
const AUDIT_SIGNING_KEY: &str = "audit-webhook-signing-S3CRET";

/// The plaintext values a fully populated deployment must never expose.
const PLAINTEXT_SECRETS: &[&str] = &[
    POSTGRES_URL,
    CLIENT_SECRET,
    SETUP_TOKEN,
    PSK,
    SMTP_PASSWORD,
    ROOT_KEY_HEX,
    AUDIT_WEBHOOK_ENDPOINT,
    AUDIT_SIGNING_KEY,
];

/// Populate every secret knob the spec enumerates and return it.
fn deployment_with_secrets() -> Deployment {
    let mut config = Deployment::default();
    config.postgres.url = Some(SecretString::new(POSTGRES_URL));
    config.oidc = Some(OidcConfig {
        issuer: "https://issuer.example".to_owned(),
        client_id: "libredev".to_owned(),
        client_secret: SecretString::new(CLIENT_SECRET),
        ..OidcConfig::default()
    });
    config.initial_setup.setup_token = Some(SecretString::new(SETUP_TOKEN));
    config.provisioner.psk = Some(SecretString::new(PSK));
    config.smtp = Some(SmtpConfig {
        host: "smtp.internal".to_owned(),
        username: Some("alerts".to_owned()),
        password: Some(SecretString::new(SMTP_PASSWORD)),
        ..SmtpConfig::default()
    });
    config.secret_key = Some(SecretKey::parse(ROOT_KEY_HEX).expect("root key parses"));
    config.audit = AuditConfig {
        disable_stdout: true,
        webhook: Some(AuditWebhookConfig {
            endpoint: SecretString::new(AUDIT_WEBHOOK_ENDPOINT),
            signing_key: SecretString::new(AUDIT_SIGNING_KEY),
            ..AuditWebhookConfig::default()
        }),
    };
    config
}

#[test]
fn debug_of_a_fully_populated_deployment_leaks_nothing() {
    let debug = format!("{:?}", deployment_with_secrets());
    for secret in PLAINTEXT_SECRETS {
        assert!(
            !debug.contains(secret),
            "Deployment Debug leaks {secret:?}:\n{debug}"
        );
    }
    assert!(debug.contains("***"), "Debug should mark redaction");
}

#[test]
fn rendered_toml_never_shows_plaintext_secrets() {
    let toml = deployment_with_secrets()
        .to_toml_string()
        .expect("toml renders");
    for secret in PLAINTEXT_SECRETS {
        assert!(!toml.contains(secret), "TOML leaks {secret:?}:\n{toml}");
    }
    // Rendered secrets must show as *** so operators can see they are set.
    assert!(toml.contains("\"***\""), "TOML should render ***:\n{toml}");
    // The deployment root key is deliberately absent from TOML entirely.
    assert!(
        !toml.contains("secret_key"),
        "root key must not serialize at all:\n{toml}"
    );
}

#[test]
fn secret_string_renders_as_redaction_everywhere_it_can_be_rendered() {
    let secret = SecretString::new(PSK);
    assert_eq!(
        "SecretString(\"***\")",
        format!("{secret:?}"),
        "Debug form drifted"
    );
    // Serialization emits the mask through the crate's own renderer.
    let mut config = Deployment::default();
    config.provisioner.psk = Some(secret.clone());
    let rendered = config.to_toml_string().expect("toml renders");
    assert!(
        rendered.contains("\"***\""),
        "TOML must render the mask, got:\n{rendered}"
    );
    assert!(!rendered.contains(PSK), "TOML leaked the psk:\n{rendered}");
    // The plaintext is only reachable through the explicitly named
    // accessor, keeping call sites auditable.
    assert_eq!(PSK, secret.reveal());
}

#[test]
fn secret_key_debug_is_masked_and_parse_errors_do_not_echo_input() {
    let key = SecretKey::parse(ROOT_KEY_HEX).expect("parses");
    assert_eq!("SecretKey(\"***\")", format!("{key:?}"));

    // Control characters and spaces are the classic way a secret gets
    // echoed through an error path into a log line.
    let long = "zz".repeat(32);
    for invalid in ["not\tvalid", "has space", long.as_str()] {
        let error = SecretKey::parse(invalid).unwrap_err().to_string();
        assert!(
            !error.contains(invalid.trim()),
            "parse error echoes the offending secret: {error}"
        );
    }
}
