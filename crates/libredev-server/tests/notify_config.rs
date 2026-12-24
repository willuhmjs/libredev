use libredev_config::{Deployment, SecretString, SmtpConfig, WebhookConfig};
use libredev_notify::Method;
use libredev_server::notify::service::{available_methods, default_method};

#[test]
fn dispatch_methods_reflect_configured_transports() {
    let inbox = Deployment::default();
    assert_eq!(available_methods(&inbox), Vec::<Method>::new());
    assert_eq!(default_method(&inbox), Method::Inbox);

    let smtp = Deployment {
        smtp: Some(SmtpConfig {
            host: "localhost".to_owned(),
            from: Some("notifications@example.com".to_owned()),
            ..SmtpConfig::default()
        }),
        ..Deployment::default()
    };
    assert_eq!(available_methods(&smtp), vec![Method::Smtp]);
    assert_eq!(default_method(&smtp), Method::Smtp);

    let webhook = Deployment {
        webhook: Some(WebhookConfig {
            endpoint: SecretString::new("https://example.com/hook"),
        }),
        ..Deployment::default()
    };
    assert_eq!(available_methods(&webhook), vec![Method::Webhook]);
    assert_eq!(default_method(&webhook), Method::Webhook);
}
