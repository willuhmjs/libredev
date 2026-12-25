//! Gate 86 deployment-security configuration registration. Pins the exact
//! surface this lane added to `libredev_config` for the four security lanes
//! (`reports/deployment-security-config-integration.md`): additive CSP,
//! Postgres authentication mode, OIDC PKI client assertions, and the SMTP
//! client-certificate pair. Each section pins defaults, layer loading, and
//! the validation matrix; the domain consumers (pool adapter, boot
//! composition, SMTP channel, OIDC routes, CSP middleware) carry their own
//! suites and are not retested here.

use std::path::PathBuf;

use libredev_config::{
    ConfigLoader, Deployment, HttpConfig, OidcConfig, SecretString, ServerConfig, SmtpConfig,
};

fn base() -> Deployment {
    let mut config = Deployment::default();
    config.postgres.url = Some(SecretString::new("postgres://libredev@db.internal/libredev"));
    config
}

// --- defaults -------------------------------------------------------------

#[test]
fn new_knobs_default_to_the_pre_lane_behavior() {
    let defaults = ServerConfig::default();
    assert!(
        defaults.http.additional_csp_policy.is_empty(),
        "the emitted CSP header must stay byte-identical unless origins are configured"
    );
    assert_eq!(defaults.postgres.authentication_mode, None);
    assert_eq!(defaults.postgres.aws_region, None);

    let oidc = OidcConfig::default();
    assert_eq!(oidc.client_key_file, None);
    assert_eq!(oidc.client_cert_file, None);
    assert_eq!(oidc.assertion_subject, None);
    assert_eq!(oidc.assertion_kid, None);
    assert_eq!(oidc.assertion_x5t, None);
    assert_eq!(oidc.assertion_lifetime_secs, None);

    let smtp = SmtpConfig::default();
    assert_eq!(smtp.client_cert_file, None);
    assert_eq!(smtp.client_key_file, None);
}

// --- layer loading ---------------------------------------------------------

#[test]
fn new_knobs_load_from_toml() {
    let config = ServerConfig::from_toml_str(
        r#"
[http]
additional_csp_policy = ["script-src https://cdn.example.com", "connect-src https://api.example.com"]

[postgres]
url = "postgres://iam_user@db.eu-west-1.rds.amazonaws.com/app"
authentication_mode = "awsiamrds"
aws_region = "eu-west-1"

[oidc]
issuer = "https://issuer.example"
client_id = "libredev"
client_key_file = "/etc/libredev/oidc-key.pem"
client_cert_file = "/etc/libredev/oidc-cert.pem"
assertion_subject = "fixed-subject"
assertion_kid = "key-1"
assertion_x5t = "sha256"
assertion_lifetime_secs = 60

[smtp]
host = "smtp.example.com"
client_cert_file = "/etc/libredev/smtp-cert.pem"
client_key_file = "/etc/libredev/smtp-key.pem"
"#,
        None,
    )
    .expect("TOML security configuration");
    assert_eq!(
        config.http.additional_csp_policy,
        vec![
            "script-src https://cdn.example.com".to_owned(),
            "connect-src https://api.example.com".to_owned(),
        ]
    );
    assert_eq!(config.postgres.authentication_mode.as_deref(), Some("awsiamrds"));
    assert_eq!(config.postgres.aws_region.as_deref(), Some("eu-west-1"));
    let oidc = config.oidc.expect("oidc section");
    assert!(oidc.client_secret.is_empty(), "assertion mode carries no secret");
    assert_eq!(oidc.client_key_file, Some(PathBuf::from("/etc/libredev/oidc-key.pem")));
    assert_eq!(oidc.client_cert_file, Some(PathBuf::from("/etc/libredev/oidc-cert.pem")));
    assert_eq!(oidc.assertion_subject.as_deref(), Some("fixed-subject"));
    assert_eq!(oidc.assertion_kid.as_deref(), Some("key-1"));
    assert_eq!(oidc.assertion_x5t.as_deref(), Some("sha256"));
    assert_eq!(oidc.assertion_lifetime_secs, Some(60));
    let smtp = config.smtp.expect("smtp section");
    assert_eq!(smtp.client_cert_file, Some(PathBuf::from("/etc/libredev/smtp-cert.pem")));
    assert_eq!(smtp.client_key_file, Some(PathBuf::from("/etc/libredev/smtp-key.pem")));
}

#[test]
fn new_knobs_load_from_environment() {
    let config = ConfigLoader::new()
        .env(
            "LIBREDEV_HTTP_ADDITIONAL_CSP_POLICY",
            "script-src https://cdn.example.com",
        )
        .env("LIBREDEV_POSTGRES_AUTHENTICATION_MODE", "awsiamrds")
        .env("LIBREDEV_POSTGRES_AWS_REGION", "us-east-1")
        .env("LIBREDEV_OIDC_CLIENT_KEY_FILE", "/etc/libredev/key.pem")
        .env("LIBREDEV_OIDC_CLIENT_CERT_FILE", "/etc/libredev/cert.pem")
        .env("LIBREDEV_OIDC_ASSERTION_SUBJECT", "subject")
        .env("LIBREDEV_OIDC_ASSERTION_KID", "kid-9")
        .env("LIBREDEV_OIDC_ASSERTION_X5T", "sha1")
        .env("LIBREDEV_OIDC_ASSERTION_LIFETIME_SECS", "45")
        .env("LIBREDEV_SMTP_CLIENT_CERT_FILE", "/etc/libredev/smime.pem")
        .env("LIBREDEV_SMTP_CLIENT_KEY_FILE", "/etc/libredev/smtp.pem")
        .load()
        .expect("environment security configuration");
    assert_eq!(
        config.http.additional_csp_policy,
        vec!["script-src https://cdn.example.com".to_owned()]
    );
    assert_eq!(config.postgres.authentication_mode.as_deref(), Some("awsiamrds"));
    assert_eq!(config.postgres.aws_region.as_deref(), Some("us-east-1"));
    let oidc = config.oidc.expect("oidc bindings materialized a section");
    assert_eq!(oidc.client_key_file, Some(PathBuf::from("/etc/libredev/key.pem")));
    assert_eq!(oidc.assertion_x5t.as_deref(), Some("sha1"));
    assert_eq!(oidc.assertion_lifetime_secs, Some(45));
    let smtp = config.smtp.expect("smtp bindings materialized a section");
    assert_eq!(smtp.client_cert_file, Some(PathBuf::from("/etc/libredev/smime.pem")));
}

#[test]
fn new_knobs_load_from_cli_flags() {
    // The flag inventory (gate 85/94) registers these names; the config
    // engine already routes them into the same bindings as env/TOML.
    let config = ConfigLoader::new()
        .flag("postgres-authentication-mode", "password")
        .flag("postgres-aws-region", "ap-southeast-2")
        .flag("oidc-client-key-file", "/tmp/k.pem")
        .flag("smtp-client-cert-file", "/tmp/c.pem")
        .flag("smtp-client-key-file", "/tmp/k.pem")
        .flag("http-additional-csp-policy", "img-src https://img.example")
        .load()
        .expect("flag security configuration");
    assert_eq!(config.postgres.authentication_mode.as_deref(), Some("password"));
    assert_eq!(config.postgres.aws_region.as_deref(), Some("ap-southeast-2"));
    assert_eq!(config.oidc.expect("oidc").client_key_file, Some(PathBuf::from("/tmp/k.pem")));
    assert_eq!(
        config.smtp.expect("smtp").client_cert_file,
        Some(PathBuf::from("/tmp/c.pem"))
    );
    assert_eq!(
        config.http.additional_csp_policy,
        vec!["img-src https://img.example".to_owned()]
    );
}

#[test]
fn authentication_mode_refuses_values_outside_the_closed_set() {
    // The mode selects the authentication path, so a typo must refuse at the
    // binding boundary (env/flag), never silently fall back to passwords.
    for value in ["AWSIAMRDS", "aws", "iam", " password", ""] {
        let result = ConfigLoader::new()
            .env("LIBREDEV_POSTGRES_AUTHENTICATION_MODE", value)
            .load();
        if value == " password" {
            // The trim in the binding admits a padded `password` deliberately
            // (env values carry whitespace accidents); the closed set itself
            // still only knows the two exact modes.
            assert!(result.is_ok(), "{value:?} should normalize");
            continue;
        }
        assert!(result.is_err(), "{value:?} must be refused");
    }
}

// --- postgres authentication_mode validation -------------------------------

fn aws_deployment() -> Deployment {
    let mut config = base();
    config.postgres.url = Some(SecretString::new(
        "postgres://iam_user@db.eu-west-1.rds.amazonaws.com:5432/libredev",
    ));
    config.postgres.authentication_mode = Some("awsiamrds".to_owned());
    config.postgres.aws_region = Some("eu-west-1".to_owned());
    config
}

#[test]
fn awsiamrds_mode_is_valid_with_region_and_credential_free_url() {
    aws_deployment()
        .validate()
        .expect("region + username-only URL is the documented awsiamrds shape");

    // Password mode keeps accepting credential-bearing URLs untouched.
    let mut password = base();
    password.postgres.url =
        Some(SecretString::new("postgres://user:hunter2@db.internal/libredev"));
    password.postgres.authentication_mode = Some("password".to_owned());
    password.validate().expect("the existing password URL behavior is unchanged");
}

#[test]
fn awsiamrds_mode_refuses_incomplete_inputs() {
    // Missing region.
    let mut missing_region = aws_deployment();
    missing_region.postgres.aws_region = None;
    let message = missing_region.validate().unwrap_err().to_string();
    assert!(message.contains("postgres.aws_region"), "{message}");

    // Region set but blank counts as missing.
    let mut blank_region = aws_deployment();
    blank_region.postgres.aws_region = Some("   ".to_owned());
    assert!(
        blank_region.validate().unwrap_err().to_string().contains("postgres.aws_region"),
        "blank region must not pass"
    );

    // A URL-embedded password is refused: an RDS token never enters config
    // and the URL password must never become a silent fallback.
    let mut password_url = aws_deployment();
    password_url.postgres.url = Some(SecretString::new(
        "postgres://iam_user:legacy@db.eu-west-1.rds.amazonaws.com/libredev",
    ));
    let message = password_url.validate().unwrap_err().to_string();
    assert!(message.contains("password"), "{message}");
    assert!(!message.contains("legacy"), "the rejected URL must not be echoed");

    // No username: the RDS signer derives its `DBUser` from the URL.
    let mut anonymous = aws_deployment();
    anonymous.postgres.url = Some(SecretString::new(
        "postgres://db.eu-west-1.rds.amazonaws.com/libredev",
    ));
    let message = anonymous.validate().unwrap_err().to_string();
    assert!(message.contains("username"), "{message}");
}

#[test]
fn unknown_authentication_mode_strings_are_refused_without_echoing() {
    let mut config = aws_deployment();
    // TOML bypasses the env-binding closed set, so `validate` is the backstop.
    config.postgres.authentication_mode = Some("AWSIAMRDS".to_owned());
    let message = config.validate().unwrap_err().to_string();
    assert!(message.contains("postgres.authentication_mode"), "{message}");
    assert!(!message.contains("AWSIAMRDS"), "the rejected value must not be echoed");
}

// --- OIDC client-credential matrix -----------------------------------------

fn oidc_base() -> Deployment {
    let mut config = base();
    let mut oidc = OidcConfig::default();
    oidc.issuer = "https://issuer.example".to_owned();
    oidc.client_id = "libredev".to_owned();
    config.oidc = Some(oidc);
    config
}

#[test]
fn classic_secret_mode_is_unchanged() {
    let mut config = oidc_base();
    config.oidc.as_mut().expect("oidc").client_secret = SecretString::new("s3cret");
    config.validate().expect("the classic client_secret deployment still validates");
}

#[test]
fn empty_secret_without_a_key_still_refuses_and_points_at_assertions() {
    let message = oidc_base().validate().unwrap_err().to_string();
    assert!(message.contains("oidc.client_secret"), "{message}");
    assert!(message.contains("client_key_file"), "the refusal must name the alternative");
}

#[test]
fn secret_and_assertion_key_are_mutually_exclusive() {
    let mut config = oidc_base();
    {
        let oidc = config.oidc.as_mut().expect("oidc");
        oidc.client_secret = SecretString::new("s3cret");
        oidc.client_key_file = Some(PathBuf::from("/etc/libredev/key.pem"));
    }
    let message = config.validate().unwrap_err().to_string();
    assert!(message.contains("mutually exclusive"), "{message}");
}

fn assertion_base() -> Deployment {
    let mut config = oidc_base();
    let oidc = config.oidc.as_mut().expect("oidc");
    oidc.client_key_file = Some(PathBuf::from("/etc/libredev/key.pem"));
    oidc.flow_cookie_key = Some(SecretString::new("flow-key-material"));
    config
}

#[test]
fn assertion_mode_validates_and_requires_the_flow_cookie_key() {
    assertion_base().validate().expect("key + explicit flow key is the assertion shape");

    let mut no_flow_key = oidc_base();
    no_flow_key.oidc.as_mut().expect("oidc").client_key_file =
        Some(PathBuf::from("/etc/libredev/key.pem"));
    let message = no_flow_key.validate().unwrap_err().to_string();
    assert!(message.contains("oidc.flow_cookie_key"), "{message}");

    let mut empty_flow_key = assertion_base();
    empty_flow_key.oidc.as_mut().expect("oidc").flow_cookie_key = Some(SecretString::new(""));
    assert!(
        empty_flow_key.validate().unwrap_err().to_string().contains("oidc.flow_cookie_key"),
        "an empty flow key is as ephemeral as none"
    );
}

#[test]
fn assertion_knobs_are_bounded() {
    // x5t closed set; the empty string and `none` both mean no thumbprint.
    for value in ["none", "", "sha1", "sha256"] {
        let mut config = assertion_base();
        let oidc = config.oidc.as_mut().expect("oidc");
        oidc.assertion_x5t = Some(value.to_owned());
        if value == "sha1" || value == "sha256" {
            oidc.client_cert_file = Some(PathBuf::from("/etc/libredev/cert.pem"));
        }
        config.validate().unwrap_or_else(|error| panic!("x5t {value:?}: {error}"));
    }
    let mut bad = assertion_base();
    bad.oidc.as_mut().expect("oidc").assertion_x5t = Some("md5".to_owned());
    assert!(bad.validate().unwrap_err().to_string().contains("oidc.assertion_x5t"));

    // A thumbprint needs the enrolled certificate.
    let mut thumbprint_without_cert = assertion_base();
    thumbprint_without_cert.oidc.as_mut().expect("oidc").assertion_x5t =
        Some("sha256".to_owned());
    assert!(
        thumbprint_without_cert
            .validate()
            .unwrap_err()
            .to_string()
            .contains("oidc.client_cert_file")
    );

    // Lifetime window 1..=300 seconds.
    for lifetime in [0, -1, 301, 3_600] {
        let mut config = assertion_base();
        config.oidc.as_mut().expect("oidc").assertion_lifetime_secs = Some(lifetime);
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("oidc.assertion_lifetime_secs"),
            "lifetime {lifetime} must be refused"
        );
    }
    for lifetime in [1, 120, 300] {
        let mut config = assertion_base();
        config.oidc.as_mut().expect("oidc").assertion_lifetime_secs = Some(lifetime);
        config.validate().unwrap_or_else(|error| panic!("lifetime {lifetime}: {error}"));
    }

    // A certificate without its private key cannot sign assertions.
    let mut cert_only = oidc_base();
    {
        let oidc = cert_only.oidc.as_mut().expect("oidc");
        oidc.client_secret = SecretString::new("s3cret");
        oidc.client_cert_file = Some(PathBuf::from("/etc/libredev/cert.pem"));
    }
    assert!(
        cert_only.validate().unwrap_err().to_string().contains("oidc.client_cert_file"),
        "a lone certificate must refuse"
    );
}

// --- SMTP client-certificate pair ------------------------------------------

fn smtp_base() -> Deployment {
    let mut config = base();
    let mut smtp = SmtpConfig::default();
    smtp.host = "smtp.example.com".to_owned();
    config.smtp = Some(smtp);
    config
}

#[test]
fn smtp_client_certificate_pair_requires_both_halves() {
    let mut both = smtp_base();
    {
        let smtp = both.smtp.as_mut().expect("smtp");
        smtp.client_cert_file = Some(PathBuf::from("/etc/libredev/cert.pem"));
        smtp.client_key_file = Some(PathBuf::from("/etc/libredev/key.pem"));
    }
    both.validate().expect("a complete pair validates");

    let mut half = smtp_base();
    half.smtp.as_mut().expect("smtp").client_key_file = Some(PathBuf::from("/etc/libredev/k.pem"));
    let message = half.validate().unwrap_err().to_string();
    assert!(message.contains("smtp.client_cert_file"), "{message}");
    assert!(message.contains("together"), "the refusal must explain the pairing");

    let mut empty_half = smtp_base();
    {
        let smtp = empty_half.smtp.as_mut().expect("smtp");
        smtp.client_cert_file = Some(PathBuf::from("/etc/libredev/cert.pem"));
        smtp.client_key_file = Some(PathBuf::new());
    }
    let message = empty_half.validate().unwrap_err().to_string();
    assert!(message.contains("smtp.client_key_file"), "{message}");
}

// --- additive CSP entries ----------------------------------------------------

#[test]
fn additional_csp_policy_refuses_empty_entries_but_defers_grammar_to_boot() {
    let mut config = base();
    config.http = HttpConfig {
        additional_csp_policy: vec![
            "script-src https://cdn.example.com".to_owned(),
            "   ".to_owned(),
        ],
        ..HttpConfig::default()
    };
    let message = config.validate().unwrap_err().to_string();
    assert!(message.contains("http.additional_csp_policy"), "{message}");

    // The config layer does NOT parse the additive grammar: entries like a
    // baseline-forbidden `frame-src` addition pass here and are refused at
    // boot by `AdditiveCspPolicy` composition (server-side test), keeping a
    // single grammar owner.
    let mut deferred = base();
    deferred.http.additional_csp_policy =
        vec!["script-src https://cdn.example.com".to_owned()];
    deferred.validate().expect("well-formed entries validate at this layer");
}

// --- redaction boundary ------------------------------------------------------

#[test]
fn credential_file_paths_are_not_secrets_but_flow_keys_are() {
    let mut config = assertion_base();
    config.smtp = {
        let mut smtp = SmtpConfig::default();
        smtp.host = "smtp.example.com".to_owned();
        smtp.client_cert_file = Some(PathBuf::from("/etc/libredev/cert.pem"));
        smtp.client_key_file = Some(PathBuf::from("/etc/libredev/key.pem"));
        smtp.password = Some(SecretString::new("smtp-password"));
        Some(smtp)
    };
    config.initial_setup.setup_token = Some(SecretString::new("setup-token"));
    let debug = format!("{config:?}");
    // Paths appear (they are operator-facing configuration, not secrets)…
    assert!(debug.contains("/etc/libredev/key.pem"));
    // …while every secret-shaped value stays masked, including the OIDC flow
    // key that assertion mode now requires.
    for secret in ["smtp-password", "setup-token", "flow-key-material"] {
        assert!(!debug.contains(secret), "Debug leaked {secret}");
    }
    let toml = config.to_toml_string().expect("TOML renders");
    for secret in ["smtp-password", "setup-token", "flow-key-material"] {
        assert!(!toml.contains(secret), "TOML leaked {secret}");
    }
}
