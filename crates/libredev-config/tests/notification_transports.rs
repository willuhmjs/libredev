use libredev_config::{ConfigLoader, Deployment, SecretString, SmtpConfig, WebhookConfig};

#[test]
fn webhook_endpoint_is_redacted_in_debug_and_serialization() {
    let config = WebhookConfig {
        endpoint: SecretString::new("https://user:endpoint-secret@example.com/hook"),
    };
    let debug = format!("{config:?}");
    let serialized = serde_json::to_string(&config).expect("serialize webhook config");
    assert!(!debug.contains("endpoint-secret"));
    assert!(!serialized.contains("endpoint-secret"));
    assert!(debug.contains("***"));
    assert!(serialized.contains("***"));
}

#[test]
fn webhook_endpoint_validation_rejects_userinfo_without_reflecting_it() {
    let deployment = Deployment {
        webhook: Some(WebhookConfig {
            endpoint: SecretString::new("https://user:validation-secret@example.com/hook"),
        }),
        ..Deployment::default()
    };
    let error = deployment
        .validate()
        .expect_err("userinfo must be rejected");
    assert!(!error.to_string().contains("validation-secret"));
}

#[test]
fn webhook_endpoint_requires_http_scheme() {
    let deployment = Deployment {
        webhook: Some(WebhookConfig {
            endpoint: SecretString::new("file:///tmp/hook"),
        }),
        ..Deployment::default()
    };
    assert!(deployment.validate().is_err());
}

#[test]
fn smtp_starttls_fields_load_from_environment_and_validate() {
    let resolved = ConfigLoader::new()
        .env(
            "LIBREDEV_PG_CONNECTION_URL",
            "postgresql://localhost/libredev",
        )
        .env("LIBREDEV_SMTP_HOST", "smtp.example.com")
        .env("LIBREDEV_SMTP_START_TLS", "true")
        .env("LIBREDEV_SMTP_TLS_SERVER_NAME", "smtp.example.com")
        .env("LIBREDEV_SMTP_CA_FILE", "/tmp/smtp-ca.pem")
        .resolve()
        .expect("resolve SMTP STARTTLS config");
    resolved.config.validate().expect("valid STARTTLS config");
    let smtp = resolved.config.smtp.expect("SMTP config");
    assert!(smtp.start_tls);
    assert_eq!(smtp.tls_server_name.as_deref(), Some("smtp.example.com"));
    assert_eq!(
        smtp.ca_file.as_deref(),
        Some(std::path::Path::new("/tmp/smtp-ca.pem"))
    );
}

#[test]
fn smtp_starttls_rejects_empty_tls_names_and_ca_paths() {
    let deployment = Deployment {
        smtp: Some(SmtpConfig {
            host: "smtp.example.com".to_owned(),
            start_tls: true,
            tls_server_name: Some(String::new()),
            ca_file: Some(std::path::PathBuf::new()),
            ..SmtpConfig::default()
        }),
        ..Deployment::default()
    };
    let error = deployment.validate().expect_err("empty TLS settings");
    let message = error.to_string();
    assert!(message.contains("smtp.tls_server_name"));
    assert!(message.contains("smtp.ca_file"));
}
