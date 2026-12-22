use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

static NEXT_FILE: AtomicU64 = AtomicU64::new(0);

struct TempFile {
    path: PathBuf,
}

impl TempFile {
    fn new(name: &str, contents: &str) -> Self {
        let sequence = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "libredev-config-{name}-{}-{sequence}.toml",
            std::process::id()
        ));
        std::fs::write(&path, contents).expect("write temp file");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn addr(value: &str) -> SocketAddr {
    value.parse().expect("valid test address")
}

fn source<'a>(resolved: &'a ResolvedConfig, flag: &str) -> &'a OptionProvenance {
    resolved
        .options
        .get(flag)
        .unwrap_or_else(|| panic!("missing provenance for {flag}"))
}

#[test]
fn canonical_env_names_derive_from_flags_and_cover_required_options() {
    let canonical = env_var_names();
    let flags = flag_names();
    for binding in OVERRIDES {
        let derived = format!("LIBREDEV_{}", binding.flag.to_uppercase().replace('-', "_"));
        assert_eq!(derived, binding.env, "bad env name for --{}", binding.flag);
        assert!(canonical.contains(&binding.env));
        assert_eq!(
            flags.contains(&binding.flag),
            !binding.read_file,
            "unexpected flag inventory entry for --{}",
            binding.flag
        );
    }

    for required in [
        "LIBREDEV_CONFIG",
        "LIBREDEV_PG_CONNECTION_URL",
        "LIBREDEV_PG_CONNECTION_URL_FILE",
        "LIBREDEV_HEALTHCHECK_ADDRESS",
        "LIBREDEV_ACCESS_URL",
        "LIBREDEV_WILDCARD_ACCESS_URL",
        "LIBREDEV_TLS_ENABLE",
        "LIBREDEV_TLS_CERT_FILE",
        "LIBREDEV_TLS_KEY_FILE",
        "LIBREDEV_TLS_ADDRESS",
        "LIBREDEV_TLS_MIN_VERSION",
        "LIBREDEV_TLS_CLIENT_CA_FILE",
        "LIBREDEV_TLS_CLIENT_AUTH",
        "LIBREDEV_STRICT_TRANSPORT_SECURITY",
        "LIBREDEV_STRICT_TRANSPORT_SECURITY_OPTIONS",
        "LIBREDEV_OIDC_ISSUER_URL",
        "LIBREDEV_OIDC_CLIENT_SECRET",
        "LIBREDEV_OIDC_CLIENT_SECRET_FILE",
        "LIBREDEV_OIDC_SCOPES",
        "LIBREDEV_OIDC_EMAIL_DOMAIN",
        "LIBREDEV_OIDC_ALLOW_SIGNUPS",
        "LIBREDEV_OIDC_USER_ROLE_MAPPING",
        "LIBREDEV_SESSION_DURATION",
        "LIBREDEV_SESSION_ABSOLUTE_MAX",
        "LIBREDEV_MAX_TOKEN_LIFETIME",
        "LIBREDEV_REQUIRE_MFA",
        "LIBREDEV_PASSKEY_ONLY_WHEN_ENROLLED",
        "LIBREDEV_METRICS_ENABLE",
        "LIBREDEV_METRICS_ADDRESS",
        "LIBREDEV_TRACE_ENABLE",
        "LIBREDEV_TRACE_LOG_EVENTS",
        "LIBREDEV_LOG_FORMAT",
        "LIBREDEV_LOG_FILE",
        "LIBREDEV_LOG_FILTER",
        "LIBREDEV_RELAY_SERVER_ENABLE",
        "LIBREDEV_RELAY_URL",
        "LIBREDEV_RELAY_QUIC_ADDRESS",
        "LIBREDEV_PROVISIONER_HEALTHCHECK_ADDRESS",
        "LIBREDEV_PROVISIONER_PSK",
        "LIBREDEV_PROVISIONER_PSK_FILE",
        "LIBREDEV_EDGE_HEALTHCHECK_ADDRESS",
    ] {
        assert!(canonical.contains(&required), "missing {required}");
    }

    for noncanonical in [
        "LIBREDEV_POSTGRES_URL",
        "LIBREDEV_PROMETHEUS_ADDRESS",
        "LIBREDEV_WILDCARD_DOMAIN",
        "LIBREDEV_OIDC_ISSUER",
        "LIBREDEV_TRACING_OTLP_ENDPOINT",
    ] {
        assert!(!canonical.contains(&noncanonical));
    }
}

#[test]
fn defaults_are_loopback_and_relay_v1_uses_websockets() {
    let config = ServerConfig::default();
    assert_eq!(config.http_address, addr("127.0.0.1:3001"));
    assert_eq!(config.health.address, addr("127.0.0.1:9120"));
    assert_eq!(config.metrics.address, addr("127.0.0.1:9121"));
    assert_eq!(config.prometheus_address, addr("127.0.0.1:9121"));
    assert_eq!(config.edge.healthcheck_address, addr("127.0.0.1:9121"));
    assert_eq!(
        config.provisioner.healthcheck_address,
        addr("127.0.0.1:9122")
    );
    assert_eq!(config.relay.quic_address, addr("127.0.0.1:3340"));
    assert_eq!(config.pprof.address, addr("127.0.0.1:6060"));
    assert!(config.relay.force_websockets);
    assert!(!config.metrics.enable);
    assert!(!config.tracing.enable);
    assert!(!config.tracing.log_events);
    assert_eq!(config.health.check_refresh, Duration::from_secs(600));
    assert_eq!(
        config.health.check_threshold_database,
        Duration::from_millis(15)
    );
    assert_eq!(config.metrics.refresh_interval, Duration::from_secs(60));
    assert_eq!(config.session.token_ttl, Duration::from_hours(24));
    assert_eq!(config.session.absolute_ttl, Duration::from_hours(720));
    assert_eq!(config.token.max_ttl, Duration::from_hours(876_600));
    assert!(config.relay.stun_enabled);

    let oidc = OidcConfig::default();
    assert!(oidc.allow_signups);
    assert_eq!(oidc.scopes, ["openid", "profile", "email"]);
    assert_eq!(oidc.username_field.as_deref(), Some("preferred_username"));
    assert_eq!(oidc.email_field.as_deref(), Some("email"));
}

#[test]
fn precedence_and_provenance_cover_all_four_layers() {
    let file = TempFile::new(
        "precedence",
        r#"
http_address = "10.0.0.1:3100"
access_url = "https://file.example.com"
session.token_ttl = 600

[metrics]
address = "10.0.0.1:9120"
"#,
    );
    let resolved = ConfigLoader::new()
        .config_path(file.path())
        .env("LIBREDEV_HTTP_ADDRESS", "10.0.0.2:3101")
        .env("LIBREDEV_ACCESS_URL", "https://env.example.com")
        .env("LIBREDEV_LOG_FORMAT", "json")
        .flag("http-address", "10.0.0.3:3102")
        .flag("log-format", "human")
        .resolve()
        .unwrap();

    assert_eq!(resolved.config.http_address, addr("10.0.0.3:3102"));
    assert_eq!(
        resolved.config.access_url.as_ref().map(Url::as_str),
        Some("https://env.example.com/")
    );
    assert_eq!(resolved.config.metrics.address, addr("10.0.0.1:9120"));
    assert_eq!(resolved.config.session.token_ttl, Duration::from_secs(600));
    assert_eq!(resolved.config.log.format, Some(LogFormat::Human));
    assert_eq!(source(&resolved, "http-address").source, ValueSource::Flag);
    assert_eq!(
        source(&resolved, "http-address").origin.as_deref(),
        Some("--http-address")
    );
    assert_eq!(source(&resolved, "access-url").source, ValueSource::Env);
    assert_eq!(
        source(&resolved, "metrics-address").source,
        ValueSource::File
    );
    assert_eq!(
        source(&resolved, "session-duration").source,
        ValueSource::File
    );
    assert_eq!(
        source(&resolved, "metrics-address").origin.as_deref(),
        Some(file.path().to_str().unwrap())
    );
    assert_eq!(
        source(&resolved, "trace-enable").source,
        ValueSource::Default
    );
    assert_eq!(source(&resolved, "trace-enable").origin, None);
    assert_eq!(source(&resolved, "log-format").source, ValueSource::Flag);

    // Env beats file for the same option (metrics-address pair).
    let env_over_file = ConfigLoader::new()
        .config_path(file.path())
        .env("LIBREDEV_METRICS_ADDRESS", "10.0.0.9:9131")
        .resolve()
        .unwrap();
    assert_eq!(env_over_file.config.metrics.address, addr("10.0.0.9:9131"));
    assert_eq!(
        source(&env_over_file, "metrics-address").source,
        ValueSource::Env
    );

    // Flag beats file for the same option (session-duration pair), and a
    // plain load with only the file proves file over default.
    let flag_over_file = ConfigLoader::new()
        .config_path(file.path())
        .flag("session-duration", "120")
        .resolve()
        .unwrap();
    assert_eq!(
        flag_over_file.config.session.token_ttl,
        Duration::from_secs(120)
    );
    assert_eq!(
        source(&flag_over_file, "session-duration").source,
        ValueSource::Flag
    );
    let file_only = ConfigLoader::new()
        .config_path(file.path())
        .resolve()
        .unwrap();
    assert_eq!(file_only.config.metrics.address, addr("10.0.0.1:9120"));
    assert_eq!(
        source(&file_only, "metrics-address").source,
        ValueSource::File
    );
    assert_eq!(
        source(&file_only, "healthcheck-address").source,
        ValueSource::Default
    );
}

#[test]
fn canonical_options_beat_aliases_regardless_of_input_order() {
    for loader in [
        ConfigLoader::new()
            .env("LIBREDEV_PROMETHEUS_ADDRESS", "127.0.0.1:9230")
            .env("LIBREDEV_METRICS_ADDRESS", "127.0.0.1:9130"),
        ConfigLoader::new()
            .env("LIBREDEV_METRICS_ADDRESS", "127.0.0.1:9130")
            .env("LIBREDEV_PROMETHEUS_ADDRESS", "127.0.0.1:9230"),
    ] {
        let resolved = loader.resolve().unwrap();
        assert_eq!(resolved.config.metrics.address, addr("127.0.0.1:9130"));
        assert_eq!(
            source(&resolved, "metrics-address").origin.as_deref(),
            Some("LIBREDEV_METRICS_ADDRESS")
        );
        // Only the alias warns; the canonical name never does (C16).
        assert_eq!(
            resolved.warnings,
            vec![ConfigWarning {
                supplied: "LIBREDEV_PROMETHEUS_ADDRESS".to_owned(),
                canonical: "LIBREDEV_METRICS_ADDRESS".to_owned(),
                source: ValueSource::Env,
            }]
        );
    }

    for loader in [
        ConfigLoader::new()
            .flag("prometheus-address", "127.0.0.1:9230")
            .flag("metrics-address", "127.0.0.1:9130"),
        ConfigLoader::new()
            .flag("metrics-address", "127.0.0.1:9130")
            .flag("prometheus-address", "127.0.0.1:9230"),
    ] {
        let resolved = loader.resolve().unwrap();
        assert_eq!(resolved.config.metrics.address, addr("127.0.0.1:9130"));
        assert_eq!(
            source(&resolved, "metrics-address").origin.as_deref(),
            Some("--metrics-address")
        );
        assert_eq!(
            resolved.warnings,
            vec![ConfigWarning {
                supplied: "--prometheus-address".to_owned(),
                canonical: "--metrics-address".to_owned(),
                source: ValueSource::Flag,
            }]
        );
    }

    // Same rule for the canonical Postgres name regardless of order.
    for loader in [
        ConfigLoader::new()
            .env("LIBREDEV_POSTGRES_URL", "postgresql://alias/db")
            .env("LIBREDEV_PG_CONNECTION_URL", "postgresql://canonical/db"),
        ConfigLoader::new()
            .env("LIBREDEV_PG_CONNECTION_URL", "postgresql://canonical/db")
            .env("LIBREDEV_POSTGRES_URL", "postgresql://alias/db"),
    ] {
        let resolved = loader.resolve().unwrap();
        assert_eq!(
            resolved.config.postgres.url.as_ref().unwrap().reveal(),
            "postgresql://canonical/db"
        );
        assert_eq!(resolved.warnings.len(), 1);
        assert_eq!(resolved.warnings[0].supplied, "LIBREDEV_POSTGRES_URL");
        assert_eq!(resolved.warnings[0].canonical, "LIBREDEV_PG_CONNECTION_URL");
    }
}

#[test]
fn legacy_address_remapping_is_deterministic_across_layers() {
    let cases = [
        (
            ConfigLoader::new()
                .flag("address", "127.0.0.1:4443")
                .flag("tls-enable", "true"),
            addr("127.0.0.1:3001"),
            Some(addr("127.0.0.1:4443")),
        ),
        (
            ConfigLoader::new()
                .flag("tls-enable", "true")
                .flag("address", "127.0.0.1:4443"),
            addr("127.0.0.1:3001"),
            Some(addr("127.0.0.1:4443")),
        ),
        (
            ConfigLoader::new()
                .flag("address", "127.0.0.1:4443")
                .flag("tls-address", "127.0.0.1:5443")
                .flag("tls-enable", "true"),
            addr("127.0.0.1:3001"),
            Some(addr("127.0.0.1:5443")),
        ),
        (
            ConfigLoader::new()
                .flag("tls-address", "127.0.0.1:5443")
                .flag("address", "127.0.0.1:4443")
                .flag("tls-enable", "true"),
            addr("127.0.0.1:3001"),
            Some(addr("127.0.0.1:5443")),
        ),
        (
            ConfigLoader::new()
                .env("LIBREDEV_ADDRESS", "127.0.0.1:4443")
                .env("LIBREDEV_TLS_ENABLE", "true")
                .flag("tls-address", "127.0.0.1:5443"),
            addr("127.0.0.1:3001"),
            Some(addr("127.0.0.1:5443")),
        ),
        (
            ConfigLoader::new()
                .env("LIBREDEV_TLS_ADDRESS", "127.0.0.1:5443")
                .env("LIBREDEV_TLS_ENABLE", "true")
                .flag("address", "127.0.0.1:4443"),
            addr("127.0.0.1:3001"),
            Some(addr("127.0.0.1:4443")),
        ),
        (
            ConfigLoader::new()
                .env("LIBREDEV_ADDRESS", "127.0.0.1:3101")
                .flag("http-address", "127.0.0.1:3102"),
            addr("127.0.0.1:3102"),
            None,
        ),
        (
            ConfigLoader::new()
                .env("LIBREDEV_HTTP_ADDRESS", "127.0.0.1:3102")
                .flag("address", "127.0.0.1:3103"),
            addr("127.0.0.1:3103"),
            None,
        ),
    ];

    for (loader, expected_http, expected_tls) in cases {
        let config = loader.load().unwrap();
        assert_eq!(config.http_address, expected_http);
        assert_eq!(
            config.tls.as_ref().and_then(|tls| tls.address),
            expected_tls
        );
    }
}

#[test]
fn tls_enable_provenance_tracks_implied_and_explicit_changes() {
    let implied = ConfigLoader::new()
        .env("LIBREDEV_TLS_CERT_FILE", "/etc/tls/env-cert.pem")
        .resolve()
        .unwrap();
    assert!(implied.config.tls.is_some());
    assert_eq!(source(&implied, "tls-enable").source, ValueSource::Env);
    assert_eq!(
        source(&implied, "tls-enable").origin.as_deref(),
        Some("LIBREDEV_TLS_CERT_FILE")
    );

    let disabled = ConfigLoader::new()
        .flag("tls-enable", "false")
        .flag("tls-cert-file", "/etc/tls/flag-cert.pem")
        .resolve()
        .unwrap();
    assert!(disabled.config.tls.is_none());
    assert_eq!(source(&disabled, "tls-enable").source, ValueSource::Flag);
    assert_eq!(
        source(&disabled, "tls-enable").origin.as_deref(),
        Some("--tls-enable")
    );

    let reenabled = ConfigLoader::new()
        .env("LIBREDEV_TLS_ENABLE", "false")
        .flag("tls-cert-file", "/etc/tls/flag-cert.pem")
        .resolve()
        .unwrap();
    assert!(reenabled.config.tls.is_some());
    assert_eq!(source(&reenabled, "tls-enable").source, ValueSource::Flag);
    assert_eq!(
        source(&reenabled, "tls-enable").origin.as_deref(),
        Some("--tls-cert-file")
    );
}

#[test]
fn config_env_selects_toml_and_config_flag_wins() {
    let env_file = TempFile::new("config-env", "http_address = \"10.0.0.1:3101\"\n");
    let flag_file = TempFile::new("config-flag", "http_address = \"10.0.0.2:3102\"\n");

    let from_env = ConfigLoader::new()
        .env("LIBREDEV_CONFIG", env_file.path().to_str().unwrap())
        .resolve()
        .unwrap();
    assert_eq!(from_env.config.http_address, addr("10.0.0.1:3101"));
    assert_eq!(source(&from_env, "config").source, ValueSource::Env);
    assert_eq!(source(&from_env, "http-address").source, ValueSource::File);

    let from_flag = ConfigLoader::new()
        .config_path(env_file.path())
        .env("LIBREDEV_CONFIG", env_file.path().to_str().unwrap())
        .flag("config", flag_file.path().to_str().unwrap())
        .resolve()
        .unwrap();
    assert_eq!(from_flag.config.http_address, addr("10.0.0.2:3102"));
    assert_eq!(source(&from_flag, "config").source, ValueSource::Flag);
    assert_eq!(
        source(&from_flag, "config").origin.as_deref(),
        Some("--config")
    );
}

#[test]
fn secret_file_variants_read_trimmed_contents() {
    let pg = TempFile::new("pg-secret", "  postgresql://db/libredev\n");
    let oidc = TempFile::new("oidc-secret", "  oidc-secret\n");
    let provisioner = TempFile::new("provisioner-secret", "  provisioner-secret\n");
    let setup = TempFile::new("setup-secret", "  setup-secret\n");
    let smtp = TempFile::new("smtp-secret", "  smtp-secret\n");

    let resolved = ConfigLoader::new()
        .env(
            "LIBREDEV_PG_CONNECTION_URL_FILE",
            pg.path().to_str().unwrap(),
        )
        .env(
            "LIBREDEV_OIDC_CLIENT_SECRET_FILE",
            oidc.path().to_str().unwrap(),
        )
        .env(
            "LIBREDEV_PROVISIONER_PSK_FILE",
            provisioner.path().to_str().unwrap(),
        )
        .env("LIBREDEV_SETUP_TOKEN_FILE", setup.path().to_str().unwrap())
        .env("LIBREDEV_SMTP_PASSWORD_FILE", smtp.path().to_str().unwrap())
        .resolve()
        .unwrap();

    assert_eq!(
        resolved.config.postgres.url.as_ref().unwrap().reveal(),
        "postgresql://db/libredev"
    );
    assert_eq!(
        resolved
            .config
            .oidc
            .as_ref()
            .unwrap()
            .client_secret
            .reveal(),
        "oidc-secret"
    );
    assert_eq!(
        resolved.config.provisioner.psk.as_ref().unwrap().reveal(),
        "provisioner-secret"
    );
    assert_eq!(
        resolved
            .config
            .initial_setup
            .setup_token
            .as_ref()
            .unwrap()
            .reveal(),
        "setup-secret"
    );
    assert_eq!(
        resolved
            .config
            .smtp
            .as_ref()
            .unwrap()
            .password
            .as_ref()
            .unwrap()
            .reveal(),
        "smtp-secret"
    );
    assert_eq!(
        source(&resolved, "pg-connection-url").source,
        ValueSource::Env
    );
    assert_eq!(
        source(&resolved, "pg-connection-url").origin.as_deref(),
        Some("LIBREDEV_PG_CONNECTION_URL_FILE")
    );
}

#[test]
fn direct_and_flag_values_beat_secret_file_env() {
    let direct = ConfigLoader::new()
        .env(
            "LIBREDEV_PG_CONNECTION_URL_FILE",
            "/nonexistent/libredev-pg-secret",
        )
        .env("LIBREDEV_PG_CONNECTION_URL", "postgresql://direct/db")
        .load()
        .unwrap();
    assert_eq!(
        direct.postgres.url.as_ref().unwrap().reveal(),
        "postgresql://direct/db"
    );

    let file = TempFile::new("pg-file-precedence", "postgresql://file/db\n");
    let config = ConfigLoader::new()
        .env(
            "LIBREDEV_PG_CONNECTION_URL_FILE",
            file.path().to_str().unwrap(),
        )
        .flag("pg-connection-url", "postgresql://flag/db")
        .load()
        .unwrap();
    assert_eq!(
        config.postgres.url.as_ref().unwrap().reveal(),
        "postgresql://flag/db"
    );
}

#[test]
fn supported_pass_through_vars_are_ignored_and_unknown_vars_fail() {
    let pass_through = pass_through_env_var_names();
    for required in [
        "LIBREDEV_AGENT_ALLOW_INSECURE",
        "LIBREDEV_MIGRATIONS_DIR",
        "LIBREDEV_TEST_PG",
        "LIBREDEV_TRACE_SESSION_ID",
        "LIBREDEV_VERSION",
        "LIBREDEV_WORKSPACE_OWNER_EMAIL",
    ] {
        assert!(pass_through.contains(&required), "missing {required}");
    }

    let mut loader = ConfigLoader::new();
    for name in pass_through {
        assert_eq!(classify_env_var(name), EnvVarKind::PassThrough, "{name}");
        loader = loader.env(name, "unused");
    }
    let parameter = format!("LIBREDEV_PARAMETER_{}", "a".repeat(64));
    let previous = format!("LIBREDEV_PARAMETER_PREVIOUS_{}", "0".repeat(64));
    let running = format!("LIBREDEV_RUNNING_WORKSPACE_AGENT_TOKEN_{}", "b".repeat(64));
    let config = loader
        .env("LIBREDEV_INTERNAL_TUNING", "unused")
        .env(parameter, "unused")
        .env(previous, "unused")
        .env(running, "unused")
        .env("PATH", "/usr/bin")
        .load()
        .unwrap();
    assert_eq!(config, ServerConfig::default());

    for unknown in [
        "LIBREDEV_HTTP_ADDRES",
        "LIBREDEV_WORKSPACE_NAMS",
        "LIBREDEV_PARAMETER_not-a-hash",
        "LIBREDEV_RUNNING_WORKSPACE_AGENT_TOKEN_not-a-hash",
        "LIBREDEV_TRACING_OTLP_ENDPOINT",
        "LIBREDEV_SERVER_URL",
    ] {
        assert_eq!(classify_env_var(unknown), EnvVarKind::Unknown);
        assert!(matches!(
            ConfigLoader::new().env(unknown, "x").load(),
            Err(ConfigError::UnknownEnvVar(name)) if name == unknown
        ));
    }
}

#[test]
fn process_env_pass_through_vars_are_preserved_and_ignored() {
    const CHILD_MARKER: &str = "CONFIG_LOADER_PROCESS_ENV_CHILD";
    const CHILD_SUCCESS: &str = "process-env-pass-through-ok";
    const VERSION_VALUE: &str = "packaging-canary-6f2a91";
    const PG_CANARY: &str = "test-pg-canary-4c8e27";
    const PG_VALUE: &str = "postgresql://ci:test-pg-canary-4c8e27@db.invalid/libredev";

    if std::env::var_os(CHILD_MARKER).is_some() {
        let resolved = ConfigLoader::from_process_env()
            .resolve()
            .expect("pass-through variables load");
        assert_eq!(resolved.config, ServerConfig::default());
        assert_eq!(std::env::var("LIBREDEV_VERSION").unwrap(), VERSION_VALUE);
        assert_eq!(std::env::var("LIBREDEV_TEST_PG").unwrap(), PG_VALUE);

        let debug = format!("{resolved:?}");
        let table = resolved.debug_options();
        for value in [VERSION_VALUE, PG_VALUE, PG_CANARY] {
            assert!(!debug.contains(value), "debug output leaked {value}");
            assert!(!table.contains(value), "option output leaked {value}");
        }
        for name in ["LIBREDEV_VERSION", "LIBREDEV_TEST_PG"] {
            assert!(
                !table.contains(name),
                "option output treated {name} as config"
            );
        }
        println!("{CHILD_SUCCESS}");
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--nocapture")
        .arg("process_env_pass_through_vars_are_preserved_and_ignored")
        .env_clear()
        .env(CHILD_MARKER, "1")
        .env("LIBREDEV_VERSION", VERSION_VALUE)
        .env("LIBREDEV_TEST_PG", PG_VALUE)
        .output()
        .expect("run isolated process environment test");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "isolated child failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains(CHILD_SUCCESS),
        "isolated child did not run\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[test]
fn compatibility_aliases_load_without_joining_canonical_inventory() {
    let config = ConfigLoader::new()
        .env("LIBREDEV_POSTGRES_URL", "postgresql://db/libredev")
        .env("LIBREDEV_PROMETHEUS_ADDRESS", "127.0.0.1:9220")
        .env("LIBREDEV_WILDCARD_DOMAIN", "apps.example.com")
        .env("LIBREDEV_OIDC_ISSUER", "https://idp.example.com")
        .env("LIBREDEV_SESSION_TOKEN_TTL", "2h")
        .env("LIBREDEV_SESSION_ABSOLUTE_TTL", "2d")
        .load()
        .unwrap();
    assert_eq!(
        config.postgres.url.as_ref().unwrap().reveal(),
        "postgresql://db/libredev"
    );
    assert_eq!(config.metrics.address, addr("127.0.0.1:9220"));
    assert_eq!(config.prometheus_address, addr("127.0.0.1:9220"));
    assert_eq!(config.wildcard_domain.as_deref(), Some("apps.example.com"));
    assert_eq!(config.session.token_ttl, Duration::from_secs(7_200));
    assert_eq!(config.session.absolute_ttl, Duration::from_hours(48));
    assert_eq!(config.oidc.unwrap().issuer, "https://idp.example.com");

    for alias in [
        "LIBREDEV_POSTGRES_URL",
        "LIBREDEV_PROMETHEUS_ADDRESS",
        "LIBREDEV_WILDCARD_DOMAIN",
        "LIBREDEV_OIDC_ISSUER",
        "LIBREDEV_SESSION_TOKEN_TTL",
        "LIBREDEV_SESSION_ABSOLUTE_TTL",
    ] {
        assert_eq!(classify_env_var(alias), EnvVarKind::Override);
        assert!(!env_var_names().contains(&alias));
        assert!(supported_env_var_names().contains(&alias));
    }

    // Every alias use warns with its canonical name (decision C16).
    let canonical_for = [
        ("LIBREDEV_POSTGRES_URL", "LIBREDEV_PG_CONNECTION_URL"),
        ("LIBREDEV_PROMETHEUS_ADDRESS", "LIBREDEV_METRICS_ADDRESS"),
        ("LIBREDEV_WILDCARD_DOMAIN", "LIBREDEV_WILDCARD_ACCESS_URL"),
        ("LIBREDEV_OIDC_ISSUER", "LIBREDEV_OIDC_ISSUER_URL"),
        ("LIBREDEV_SESSION_TOKEN_TTL", "LIBREDEV_SESSION_DURATION"),
        (
            "LIBREDEV_SESSION_ABSOLUTE_TTL",
            "LIBREDEV_SESSION_ABSOLUTE_MAX",
        ),
    ];
    let resolved = ConfigLoader::new()
        .env("LIBREDEV_POSTGRES_URL", "postgresql://db/libredev")
        .env("LIBREDEV_PROMETHEUS_ADDRESS", "127.0.0.1:9220")
        .env("LIBREDEV_WILDCARD_DOMAIN", "apps.example.com")
        .env("LIBREDEV_OIDC_ISSUER", "https://idp.example.com")
        .env("LIBREDEV_SESSION_TOKEN_TTL", "2h")
        .env("LIBREDEV_SESSION_ABSOLUTE_TTL", "2d")
        .resolve()
        .unwrap();
    for (alias, canonical) in canonical_for {
        assert!(
            resolved.warnings.iter().any(|warning| {
                warning.supplied == alias
                    && warning.canonical == canonical
                    && warning.source == ValueSource::Env
            }),
            "missing alias warning for {alias}: {:?}",
            resolved.warnings
        );
    }
}

#[test]
fn typed_options_parse_enums_lists_and_durations() {
    let config = ConfigLoader::new()
        .env("LIBREDEV_HEALTH_CHECK_THRESHOLD_DATABASE", "25ms")
        .env("LIBREDEV_HEALTH_CHECK_REFRESH", "2m")
        .env("LIBREDEV_METRICS_REFRESH_INTERVAL", "2m")
        .env("LIBREDEV_SESSION_DURATION", "2h")
        .env("LIBREDEV_SESSION_ABSOLUTE_MAX", "2d")
        .env("LIBREDEV_MAX_TOKEN_LIFETIME", "3d")
        .env("LIBREDEV_LOG_FORMAT", "json")
        .env("LIBREDEV_TLS_MIN_VERSION", "tls13")
        .env("LIBREDEV_TLS_CLIENT_AUTH", "require-and-verify")
        .env(
            "LIBREDEV_STRICT_TRANSPORT_SECURITY_OPTIONS",
            "includeSubDomains, preload",
        )
        .env(
            "LIBREDEV_PROXY_TRUSTED_ORIGINS",
            "10.0.0.0/8, 172.16.0.0/12",
        )
        .env("LIBREDEV_OIDC_SCOPES", "openid, profile, email")
        .env("LIBREDEV_OIDC_ALLOW_SIGNUPS", "true")
        .env("LIBREDEV_HTTP_READ_TIMEOUT", "30")
        .load()
        .unwrap();
    assert_eq!(
        config.health.check_threshold_database,
        Duration::from_millis(25)
    );
    assert_eq!(config.health.check_refresh, Duration::from_secs(120));
    assert_eq!(config.metrics.refresh_interval, Duration::from_secs(120));
    assert_eq!(config.session.token_ttl, Duration::from_secs(7_200));
    assert_eq!(config.session.absolute_ttl, Duration::from_hours(48));
    assert_eq!(config.token.max_ttl, Duration::from_hours(72));
    assert_eq!(config.log.format, Some(LogFormat::Json));
    assert_eq!(config.trusted_proxies.len(), 2);
    assert_eq!(config.trusted_proxies[0].to_string(), "10.0.0.0/8");
    let tls = config.tls.unwrap();
    assert_eq!(tls.min_version, TlsMinVersion::Tls13);
    assert_eq!(tls.client_auth, TlsClientAuth::RequireAndVerify);
    assert_eq!(
        tls.strict_transport_security_options,
        ["includeSubDomains", "preload"]
    );
    assert_eq!(config.http.read_timeout, Some(Duration::from_secs(30)));

    for (key, value) in [
        ("LIBREDEV_LOG_FORMAT", "xml"),
        ("LIBREDEV_HTTP_READ_TIMEOUT", "500ms"),
        ("LIBREDEV_HEALTH_CHECK_REFRESH", "18446744073709551615d"),
    ] {
        let error = ConfigLoader::new().env(key, value).load().unwrap_err();
        assert!(matches!(error, ConfigError::InvalidValue { key: actual, .. } if actual == key));
    }
}

#[test]
fn duration_serialization_rejects_truncation() {
    let mut seconds = ServerConfig::default();
    seconds.session.token_ttl = Duration::from_millis(1_500);

    let mut optional_seconds = ServerConfig::default();
    optional_seconds.http.read_timeout = Some(Duration::from_millis(1_500));

    let mut millis = ServerConfig::default();
    millis.health.check_threshold_database = Duration::from_nanos(1);

    for result in [
        seconds.to_toml_string(),
        optional_seconds.to_toml_string(),
        millis.to_toml_string(),
    ] {
        assert!(matches!(result, Err(ConfigError::Serialize(_))));
    }
}

#[test]
fn canonical_resolved_toml_reloads_without_legacy_keys() {
    let resolved = ConfigLoader::new()
        .env("LIBREDEV_HTTP_ADDRESS", "127.0.0.1:3201")
        .env("LIBREDEV_WILDCARD_ACCESS_URL", "https://*.apps.example.com")
        .env("LIBREDEV_HEALTHCHECK_ADDRESS", "127.0.0.1:9130")
        .env("LIBREDEV_METRICS_ADDRESS", "127.0.0.1:9131")
        .env("LIBREDEV_METRICS_ENABLE", "true")
        .env("LIBREDEV_TRACE_ENABLE", "true")
        .env("LIBREDEV_TRACE_LOG_EVENTS", "true")
        .env("LIBREDEV_LOG_FORMAT", "json")
        .env("LIBREDEV_RELAY_QUIC_ADDRESS", "127.0.0.1:3340")
        .env("LIBREDEV_PROVISIONER_HEALTHCHECK_ADDRESS", "127.0.0.1:9122")
        .env("LIBREDEV_EDGE_HEALTHCHECK_ADDRESS", "127.0.0.1:9121")
        .env("LIBREDEV_SESSION_DURATION", "2h")
        .env("LIBREDEV_SESSION_ABSOLUTE_MAX", "2d")
        .env("LIBREDEV_MAX_TOKEN_LIFETIME", "3d")
        .resolve()
        .unwrap();

    let dump = resolved.config.to_toml_string().unwrap();
    let reparsed = ServerConfig::from_toml_str(&dump, None).unwrap();
    assert_eq!(reparsed, resolved.config);
    assert_eq!(reparsed.to_toml_string().unwrap(), dump);
    assert!(dump.contains("wildcard_access_url"));
    assert!(dump.contains("[metrics]"));
    assert!(dump.contains("[trace]"));
    assert!(dump.contains("[token]"));
    assert!(!dump.contains("prometheus_address"));
    assert!(!dump.contains("wildcard_domain"));
    assert!(!dump.contains("embedded ="));
    assert!(!dump.contains("[tracing]"));
}

#[test]
fn legacy_toml_aliases_still_load_and_record_file_provenance() {
    let file = TempFile::new(
        "legacy-toml",
        r#"
prometheus_address = "127.0.0.1:9220"
proxy_trusted_origins = ["10.0.0.0/8"]
wildcard_domain = "apps.example.com"

[relay]
embedded = false

[tracing]
enable = true
log_events = true
"#,
    );
    let resolved = ConfigLoader::new()
        .config_path(file.path())
        .resolve()
        .unwrap();
    assert_eq!(resolved.config.metrics.address, addr("127.0.0.1:9220"));
    assert_eq!(
        resolved.config.wildcard_domain.as_deref(),
        Some("apps.example.com")
    );
    assert!(!resolved.config.relay.enable);
    assert!(resolved.config.tracing.enable);
    assert!(resolved.config.tracing.log_events);
    assert_eq!(resolved.config.trusted_proxies.len(), 1);
    assert_eq!(resolved.config.trusted_proxies[0].to_string(), "10.0.0.0/8");
    assert_eq!(
        source(&resolved, "proxy-trusted-origins").source,
        ValueSource::File
    );
    assert_eq!(
        source(&resolved, "proxy-trusted-origins").origin.as_deref(),
        Some(file.path().to_str().unwrap())
    );
    assert_eq!(
        source(&resolved, "metrics-address").source,
        ValueSource::File
    );
    assert_eq!(
        source(&resolved, "wildcard-access-url").source,
        ValueSource::File
    );
    assert_eq!(
        source(&resolved, "relay-server-enable").source,
        ValueSource::File
    );
    assert_eq!(source(&resolved, "trace-enable").source, ValueSource::File);

    // Each legacy file key warns once with its canonical replacement (C16).
    let warned: Vec<(&str, &str)> = resolved
        .warnings
        .iter()
        .map(|warning| (warning.supplied.as_str(), warning.canonical.as_str()))
        .collect();
    assert_eq!(
        warned,
        [
            ("prometheus_address", "metrics.address"),
            ("proxy_trusted_origins", "trusted_proxies"),
            ("relay.embedded", "relay.enable"),
            ("tracing", "trace"),
            ("wildcard_domain", "wildcard_access_url"),
        ]
    );
    assert!(
        resolved
            .warnings
            .iter()
            .all(|warning| warning.source == ValueSource::File)
    );
}

#[test]
fn debug_options_reports_sources_without_secret_values() {
    let resolved = ConfigLoader::new()
        .env(
            "LIBREDEV_PG_CONNECTION_URL",
            "postgresql://u:secret@db/libredev",
        )
        .env("LIBREDEV_OIDC_CLIENT_SECRET", "oidc-secret")
        .resolve()
        .unwrap();
    let table = resolved.debug_options();
    assert!(table.contains("FLAG\tENV\tSOURCE\tORIGIN"));
    assert!(table.contains(
        "pg-connection-url\tLIBREDEV_PG_CONNECTION_URL\tenv\tLIBREDEV_PG_CONNECTION_URL"
    ));
    assert!(table.contains("config\tLIBREDEV_CONFIG\tdefault\t-"));
    assert!(!table.contains("oidc-secret"));
    assert!(!table.contains("pg-secret"));
    assert!(!table.contains("postgresql://"));
}

#[test]
fn unknown_toml_keys_and_flags_are_rejected() {
    assert!(matches!(
        ServerConfig::from_toml_str("bogus_key = 1\n", None),
        Err(ConfigError::UnknownTomlKeys { keys, .. }) if keys == ["bogus_key"]
    ));
    assert!(matches!(
        ConfigLoader::new().flag("nope", "x").load(),
        Err(ConfigError::UnknownFlag(name)) if name == "nope"
    ));
    assert!(matches!(
        ConfigLoader::new()
            .flag("pg-connection-url-file", "/nonexistent/secret")
            .load(),
        Err(ConfigError::UnknownFlag(name)) if name == "pg-connection-url-file"
    ));
}

#[test]
fn secrets_are_redacted_from_debug_and_toml() {
    let config = ConfigLoader::new()
        .env(
            "LIBREDEV_PG_CONNECTION_URL",
            "postgresql://u:pg-secret@db/libredev",
        )
        .env("LIBREDEV_OIDC_CLIENT_SECRET", "oidc-secret")
        .env("LIBREDEV_SMTP_PASSWORD", "smtp-secret")
        .load()
        .unwrap();
    let debug = format!("{config:?}");
    let dump = config.to_toml_string().unwrap();
    for secret in ["pg-secret", "oidc-secret", "smtp-secret"] {
        assert!(!debug.contains(secret));
        assert!(!dump.contains(secret));
    }
    assert!(debug.contains("***"));
    assert!(dump.contains("\"***\""));

    let reparsed = ServerConfig::from_toml_str(&dump, None).unwrap();
    assert_eq!(reparsed.postgres.url.as_ref().unwrap().reveal(), "***");
}

#[test]
fn validation_accepts_minimal_config_and_batches_problems() {
    let valid = ConfigLoader::new()
        .env("LIBREDEV_PG_CONNECTION_URL", "postgresql://db/libredev")
        .load_validated()
        .unwrap();
    assert_eq!(valid.http_address, addr("127.0.0.1:3001"));

    let invalid = ConfigLoader::new()
        .env("LIBREDEV_PG_CONNECTION_URL", "mysql://db/libredev")
        .env("LIBREDEV_ACCESS_URL", "ftp://files.example.com")
        .env("LIBREDEV_WILDCARD_ACCESS_URL", "ftp://apps.example.com")
        .env("LIBREDEV_TLS_CERT_FILE", "/etc/tls/cert.pem")
        .env("LIBREDEV_METRICS_ENABLE", "true")
        .env("LIBREDEV_METRICS_ADDRESS", "127.0.0.1:3001")
        .env("LIBREDEV_SESSION_DURATION", "900")
        .env("LIBREDEV_SESSION_ABSOLUTE_MAX", "300")
        .load()
        .unwrap();
    let error = invalid.validate().unwrap_err();
    let ConfigError::Validation { problems } = error else {
        panic!("expected validation errors")
    };
    let joined = problems.join("\n");
    assert!(joined.contains("postgres.url scheme"));
    assert!(joined.contains("access_url scheme"));
    assert!(joined.contains("wildcard_access_url scheme"));
    assert!(joined.contains("tls.cert_file"));
    assert!(joined.contains("port conflict"));
    assert!(joined.contains("session.token_ttl"));
}

#[test]
fn mfa_policy_defaults_off_and_parses_all_layers() {
    let defaults = ServerConfig::default();
    assert_eq!(defaults.mfa.require_mfa, RequireMfa::Off);
    assert!(!defaults.mfa.passkey_only_when_enrolled);

    let resolved = ConfigLoader::new()
        .env("LIBREDEV_REQUIRE_MFA", "totp")
        .env("LIBREDEV_PASSKEY_ONLY_WHEN_ENROLLED", "true")
        .resolve()
        .unwrap();
    assert_eq!(resolved.config.mfa.require_mfa, RequireMfa::Totp);
    assert!(resolved.config.mfa.passkey_only_when_enrolled);
    assert_eq!(source(&resolved, "require-mfa").source, ValueSource::Env);

    let config = ConfigLoader::new()
        .env("LIBREDEV_REQUIRE_MFA", "totp")
        .flag("require-mfa", "passkey")
        .flag("passkey-only-when-enrolled", "false")
        .load()
        .unwrap();
    assert_eq!(config.mfa.require_mfa, RequireMfa::Passkey);
    assert!(!config.mfa.passkey_only_when_enrolled);

    let file = TempFile::new("mfa-policy", "[mfa]\nrequire_mfa = \"oidc\"\n");
    let config = ConfigLoader::new()
        .config_path(file.path().to_path_buf())
        .load()
        .unwrap();
    assert_eq!(config.mfa.require_mfa, RequireMfa::Oidc);

    let rendered = config.to_toml_string().unwrap();
    assert!(rendered.contains("[mfa]"));
    assert_eq!(
        ServerConfig::from_toml_str(&rendered, None).unwrap(),
        config
    );

    for value in ["always", "ready", "webauthn"] {
        let error = ConfigLoader::new()
            .env("LIBREDEV_REQUIRE_MFA", value)
            .load()
            .unwrap_err();
        assert!(
            matches!(error, ConfigError::InvalidValue { key, .. }
                if key == "LIBREDEV_REQUIRE_MFA"),
            "value {value:?} must be rejected"
        );
    }
}

#[test]
fn mfa_policy_validation_requires_oidc_for_the_oidc_factor() {
    let error = ConfigLoader::new()
        .env("LIBREDEV_PG_CONNECTION_URL", "postgresql://db/libredev")
        .env("LIBREDEV_REQUIRE_MFA", "oidc")
        .load_validated()
        .unwrap_err();
    let ConfigError::Validation { problems } = error else {
        panic!("expected validation error")
    };
    assert!(problems.join("\n").contains("mfa.require_mfa"));

    // The other factors need no identity provider, and no policy is always
    // valid.
    for value in ["off", "passkey", "totp"] {
        ConfigLoader::new()
            .env("LIBREDEV_PG_CONNECTION_URL", "postgresql://db/libredev")
            .env("LIBREDEV_REQUIRE_MFA", value)
            .env("LIBREDEV_PASSKEY_ONLY_WHEN_ENROLLED", "true")
            .load_validated()
            .unwrap_or_else(|error| panic!("no provider required for factor {value}: {error}"));
    }
}

#[test]
fn health_listener_conflicts_with_every_control_plane_listener() {
    type CollisionCase = (&'static str, fn(&mut ServerConfig), &'static str);

    fn valid_config() -> ServerConfig {
        ConfigLoader::new()
            .env("LIBREDEV_PG_CONNECTION_URL", "postgresql://db/libredev")
            .load()
            .unwrap()
    }

    let mut control = valid_config();
    control.validate().unwrap();
    control.edge.healthcheck_address = control.health.address;
    control.provisioner.healthcheck_address = control.health.address;
    control.validate().unwrap();

    let cases: [CollisionCase; 5] = [
        (
            "http",
            |config| config.http_address = config.health.address,
            "http_address and health.address",
        ),
        (
            "metrics",
            |config| {
                config.metrics.enable = true;
                config.metrics.address = config.health.address;
            },
            "health.address and metrics.address",
        ),
        (
            "pprof",
            |config| {
                config.pprof.enable = true;
                config.pprof.address = config.health.address;
            },
            "health.address and pprof.address",
        ),
        (
            "tls",
            |config| {
                config.tls = Some(TlsConfig {
                    cert_file: PathBuf::from("cert.pem"),
                    key_file: PathBuf::from("key.pem"),
                    address: Some(config.health.address),
                    ..TlsConfig::default()
                });
            },
            "health.address and tls.address",
        ),
        (
            "mesh",
            |config| {
                config.mesh.enable = true;
                config.mesh.wireguard_port = config.health.address.port();
            },
            "health.address and mesh.wireguard_port",
        ),
    ];

    for (name, set_collision, listener_names) in cases {
        let mut config = valid_config();
        set_collision(&mut config);
        let ConfigError::Validation { problems } = config.validate().unwrap_err() else {
            panic!("expected validation failure for {name}");
        };
        let expected = format!(
            "port conflict: {listener_names} both use {}",
            config.health.address.port()
        );
        assert_eq!(problems, vec![expected], "{name}");
    }
}

#[test]
fn missing_file_and_invalid_values_name_the_input() {
    let missing = ConfigLoader::new()
        .config_path("/nonexistent/libredev.toml")
        .load();
    assert!(matches!(missing, Err(ConfigError::Io { .. })));

    let invalid = ConfigLoader::new()
        .env("LIBREDEV_MESH_WIREGUARD_PORT", "not-a-port")
        .load();
    assert!(matches!(
        invalid,
        Err(ConfigError::InvalidValue { key, .. }) if key == "LIBREDEV_MESH_WIREGUARD_PORT"
    ));
}

const SECRET_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const SECRET_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const OTHER_B64: &str = "AAFCawQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

#[cfg(unix)]
fn secret_file(name: &str, contents: &str, mode: u32) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;

    let sequence = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "libredev-config-{name}-{}-{sequence}.tmp",
        std::process::id()
    ));
    std::fs::write(&path, contents).expect("write secret file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    path
}

#[test]
fn secret_key_env_accepts_hex_and_base64url() {
    let expected = SecretKey::parse(SECRET_HEX).expect("key");
    let hex = ConfigLoader::new()
        .env("LIBREDEV_SECRET_KEY", SECRET_HEX)
        .load()
        .expect("hex key");
    let b64 = ConfigLoader::new()
        .env("LIBREDEV_SECRET_KEY", SECRET_B64)
        .load()
        .expect("base64url key");

    assert_eq!(hex.secret_key.as_ref(), Some(&expected));
    assert_eq!(b64.secret_key.as_ref(), Some(&expected));
}

#[test]
fn secret_key_rejections_mask_the_value() {
    let error = ConfigLoader::new()
        .env("LIBREDEV_SECRET_KEY", "000102")
        .load()
        .expect_err("short key must fail");
    let text = error.to_string();

    assert!(text.contains("LIBREDEV_SECRET_KEY"));
    assert!(text.contains("<redacted>"));
    assert!(
        !text.contains("000102"),
        "error echoed key material: {text}"
    );

    let unknown_shape = ConfigLoader::new()
        .env("LIBREDEV_SECRET_KEY", "not-a-key!")
        .load();
    assert!(matches!(
        unknown_shape,
        Err(ConfigError::InvalidValue { key, .. }) if key == "LIBREDEV_SECRET_KEY"
    ));
}

#[test]
fn secret_key_never_reaches_debug_toml_or_provenance_and_has_no_toml_key() {
    let resolved = ConfigLoader::new()
        .env("LIBREDEV_SECRET_KEY", SECRET_HEX)
        .resolve()
        .expect("resolve");
    let debug = format!("{:?}", resolved.config);
    let dump = resolved.config.to_toml_string().expect("render");
    let table = resolved.debug_options();

    assert!(debug.contains("SecretKey(\"***\")"), "{debug}");
    for surface in [&debug, &dump, &table] {
        assert!(!surface.contains(SECRET_HEX), "leaked into {surface}");
        assert!(!surface.contains(SECRET_B64), "leaked into {surface}");
    }

    // The root key is flag/env-only: TOML has no field for it.
    assert!(
        ServerConfig::from_toml_str(&format!("secret_key = \"{SECRET_HEX}\""), None).is_err(),
        "secret_key must not be a TOML key"
    );
    // And rendering defaults stays lossless.
    let round = ServerConfig::from_toml_str(&ServerConfig::default_toml(), None)
        .expect("default roundtrip");
    assert_eq!(round, ServerConfig::default());
}

#[cfg(unix)]
#[test]
fn secret_key_file_requires_restricted_permissions() {
    let open = secret_file("secret-key-open", &format!("{SECRET_HEX}\n"), 0o644);
    let error = ConfigLoader::new()
        .flag("secret-key-file", open.to_str().expect("utf-8 path"))
        .load()
        .expect_err("group-readable key file must fail");
    assert!(
        error.to_string().contains("chmod 0600"),
        "unexpected error: {error}"
    );
    let _ = std::fs::remove_file(open);

    let restricted = secret_file("secret-key-locked", &format!("{SECRET_HEX}\n"), 0o600);
    let config = ConfigLoader::new()
        .flag("secret-key-file", restricted.to_str().expect("utf-8 path"))
        .load()
        .expect("restricted key file loads");
    assert_eq!(
        config.secret_key.as_ref(),
        Some(&SecretKey::parse(SECRET_HEX).expect("key"))
    );
    let _ = std::fs::remove_file(restricted);
}

#[cfg(unix)]
#[test]
fn secret_key_sources_follow_contract_priority() {
    // Flag file beats the direct env var (spec 35 section 2 source order).
    let flag_file = secret_file("secret-key-flag", &format!("{SECRET_HEX}\n"), 0o600);
    let resolved = ConfigLoader::new()
        .env("LIBREDEV_SECRET_KEY", OTHER_B64)
        .flag("secret-key-file", flag_file.to_str().expect("utf-8 path"))
        .resolve()
        .expect("resolve");
    assert_eq!(
        resolved.config.secret_key.as_ref(),
        Some(&SecretKey::parse(SECRET_HEX).expect("key"))
    );
    assert_eq!(
        source(&resolved, "secret-key-file").source,
        ValueSource::Flag
    );
    let _ = std::fs::remove_file(flag_file);

    // The file env var beats the direct env var (file source first).
    let env_file = secret_file("secret-key-env", SECRET_HEX, 0o600);
    let resolved = ConfigLoader::new()
        .env("LIBREDEV_SECRET_KEY", OTHER_B64)
        .env(
            "LIBREDEV_SECRET_KEY_FILE",
            env_file.to_str().expect("utf-8 path"),
        )
        .resolve()
        .expect("resolve");
    assert_eq!(
        resolved.config.secret_key.as_ref(),
        Some(&SecretKey::parse(SECRET_HEX).expect("key"))
    );
    let _ = std::fs::remove_file(env_file);
}

#[test]
fn secret_key_missing_file_is_an_io_error() {
    let error = ConfigLoader::new()
        .flag("secret-key-file", "/nonexistent/libredev-secret-key")
        .load();
    assert!(matches!(error, Err(ConfigError::Io { .. })), "{error:?}");
}

#[test]
fn dangerous_ephemeral_auth_parses_from_env_and_survives_toml_roundtrip() {
    let config = ConfigLoader::new()
        .env("LIBREDEV_DANGEROUS_EPHEMERAL_AUTH", "true")
        .load()
        .expect("load");
    assert!(config.dangerous_ephemeral_auth);
    assert!(!ServerConfig::default().dangerous_ephemeral_auth);

    let round = ServerConfig::from_toml_str(&config.to_toml_string().expect("render"), None)
        .expect("roundtrip");
    assert!(round.dangerous_ephemeral_auth);
}

#[test]
fn oidc_flow_cookie_key_precedence_and_masking() {
    const SECRET: &str = "flag-flow-cookie-secret";
    const TOML_SECRET: &str = "toml-flow-cookie-secret";
    let toml = TempFile::new(
        "oidc-flow-cookie-toml",
        "[oidc]\nissuer = \"https://idp.example.com\"\nflow_cookie_key = \"toml-flow-cookie-secret\"\n",
    );

    // Flag beats env beats TOML.
    let resolved = ConfigLoader::new()
        .config_path(toml.path())
        .env("LIBREDEV_OIDC_FLOW_COOKIE_KEY", "env-flow-cookie-secret")
        .flag("oidc-flow-cookie-key", SECRET)
        .resolve()
        .expect("resolve");
    let key = resolved
        .config
        .oidc
        .as_ref()
        .expect("oidc table")
        .flow_cookie_key
        .as_ref()
        .expect("flow cookie key");
    assert_eq!(SECRET, key.reveal());
    assert_eq!(
        source(&resolved, "oidc-flow-cookie-key").source,
        ValueSource::Flag
    );
    let toml_render = resolved.config.to_toml_string().expect("render");
    assert!(
        toml_render.contains("flow_cookie_key = \"***\""),
        "{toml_render}"
    );
    let debug = format!("{:?}", resolved.config);
    assert!(
        debug.contains("flow_cookie_key: Some(SecretString(\"***\"))"),
        "{debug}"
    );
    for surface in [&debug, &toml_render, &resolved.debug_options()] {
        for secret in [SECRET, TOML_SECRET, "env-flow-cookie-secret"] {
            assert!(!surface.contains(secret), "secret leaked into {surface}");
        }
    }

    // The `_FILE` flag form carries the file content and follows the same
    // masking.
    let secret_file = secret_file("oidc-flow-cookie-file", &format!("{SECRET}\n"), 0o600);
    let resolved = ConfigLoader::new()
        .flag(
            "oidc-flow-cookie-key-file",
            secret_file.display().to_string(),
        )
        .resolve()
        .expect("file flag resolve");
    let key = resolved
        .config
        .oidc
        .as_ref()
        .expect("oidc table")
        .flow_cookie_key
        .as_ref()
        .expect("flow cookie key");
    assert_eq!(SECRET, key.reveal());
    assert_eq!(
        source(&resolved, "oidc-flow-cookie-key-file").source,
        ValueSource::Flag
    );
    assert!(!format!("{:?}", resolved.config).contains(SECRET));
}

#[test]
fn oidc_use_userinfo_parses_and_rejects_unknown_modes() {
    let config = ConfigLoader::new()
        .env("LIBREDEV_OIDC_USE_USERINFO", "always")
        .load()
        .expect("always parses");
    assert_eq!(
        config.oidc.as_ref().expect("oidc").use_userinfo,
        OidcUserinfoMode::Always
    );
    let default = ServerConfig::default();
    assert_eq!(
        default.oidc.as_ref().map(|o| o.use_userinfo),
        None,
        "the oidc table stays absent until something sets it"
    );

    let error = ConfigLoader::new()
        .flag("oidc-use-userinfo", "sometimes")
        .load()
        .expect_err("unknown mode must be rejected");
    assert!(
        matches!(error, ConfigError::InvalidValue { .. }),
        "{error:?}"
    );
    assert!(
        error.to_string().contains("never, auto, or always"),
        "{error}"
    );
}

#[test]
fn migrate_never_follows_precedence_and_roundtrips_toml() {
    let toml = TempFile::new("migrate-never-toml", "migrate_never = true\n");
    let config = ConfigLoader::new()
        .config_path(toml.path())
        .load()
        .expect("toml layer");
    assert!(config.migrate_never, "TOML sets migrate_never");

    let config = ConfigLoader::new()
        .config_path(toml.path())
        .flag("migrate-never", "false")
        .load()
        .expect("flag layer");
    assert!(!config.migrate_never, "the flag must beat the TOML file");
    assert!(!ServerConfig::default().migrate_never);

    let round = ServerConfig::from_toml_str(&config.to_toml_string().expect("render"), None)
        .expect("roundtrip");
    assert!(!round.migrate_never);
}

#[test]
fn f7_listener_defaults_bind_health_and_metrics_to_separate_ports() {
    // Spec 31 F7 (not reopenable): control-plane health on 9120, metrics on
    // 9121, as separate dedicated listeners; nothing shares the API port.
    let config = ConfigLoader::new().load().expect("defaults load");
    assert_eq!(config.http_address, addr("127.0.0.1:3001"));
    assert_eq!(config.health.address, addr("127.0.0.1:9120"));
    assert_eq!(config.metrics.address, addr("127.0.0.1:9121"));
    assert_eq!(config.prometheus_address, addr("127.0.0.1:9121"));
    assert_ne!(config.health.address, config.metrics.address);
    let ports = [
        config.http_address.port(),
        config.health.address.port(),
        config.metrics.address.port(),
    ];
    for (index, port) in ports.iter().enumerate() {
        for other in &ports[index + 1..] {
            assert_ne!(port, other, "F7 listeners must not share a port");
        }
    }

    // Enabling the metrics listener keeps it on its own F7 port and the
    // assembled config validates (no port conflict against the defaults).
    let enabled = ConfigLoader::new()
        .env("LIBREDEV_PG_CONNECTION_URL", "postgresql://db/libredev")
        .env("LIBREDEV_METRICS_ENABLE", "true")
        .load_validated()
        .expect("F7 defaults validate");
    assert_eq!(enabled.metrics.address, addr("127.0.0.1:9121"));
    assert_eq!(enabled.health.address, addr("127.0.0.1:9120"));
}

#[test]
fn unknown_toml_keys_enumerate_every_offender() {
    let file = TempFile::new(
        "unknown-keys",
        r"
bogus_key = 1
redirect_to = true

[metrics]
collect_bogus = true

[bogus_section]
deep.deeper = 1
",
    );
    let error = ConfigLoader::new()
        .config_path(file.path())
        .load()
        .expect_err("unknown keys must be rejected");
    let text = error.to_string();
    let ConfigError::UnknownTomlKeys { path, keys } = error else {
        panic!("expected UnknownTomlKeys, got {text}")
    };
    assert_eq!(path.as_deref(), Some(file.path()));
    // Every offender is named; children of an unknown section are not
    // repeated beyond the outermost key.
    assert_eq!(
        keys,
        [
            "bogus_key",
            "bogus_section",
            "metrics.collect_bogus",
            "redirect_to"
        ]
    );
    for offender in &keys {
        assert!(text.contains(offender), "{text}");
    }
    assert!(text.contains("unknown keys in configuration"));
    assert!(text.contains("canonical names"));

    // Canonical and approved-compatibility keys stay accepted.
    ServerConfig::from_toml_str(&ServerConfig::default_toml(), None).expect("canonical keys");
    ServerConfig::from_toml_str("prometheus_address = \"127.0.0.1:9220\"\n", None)
        .expect("approved legacy key still loads");
}

#[test]
fn every_binding_toml_path_is_accepted_by_the_file_schema() {
    // Drift guard: a binding's canonical TOML path must never surface as an
    // unknown key. Values may still fail type checking; only the key matters.
    for binding in OVERRIDES.iter().filter(|binding| !binding.toml.is_empty()) {
        let result = ServerConfig::from_toml_str(&format!("{} = 0\n", binding.toml), None);
        assert!(
            !matches!(result, Err(ConfigError::UnknownTomlKeys { .. })),
            "schema rejected key {}",
            binding.toml
        );
    }
    // The schema set is derived from the override table plus legacy keys.
    let schema = toml_schema_paths();
    assert!(schema.contains("metrics.address"));
    assert!(schema.contains("prometheus_address"));
    assert!(schema.contains("metrics"));
    assert!(schema.contains("trace"));
    assert!(schema.contains("tls"));
    assert!(!schema.contains("secret_key"));
    assert!(!schema.contains("prometheus.address"));
}

#[test]
fn legacy_alias_names_warn_with_canonical_names_across_layers() {
    let pg_file = TempFile::new("alias-warning-pg-file", "postgresql://file/db\n");

    let resolved = ConfigLoader::new()
        .env(
            "LIBREDEV_POSTGRES_URL_FILE",
            pg_file.path().to_str().unwrap(),
        )
        .env("LIBREDEV_SESSION_TOKEN_TTL", "2h")
        .flag("prometheus-address", "127.0.0.1:9220")
        .resolve()
        .expect("aliases load");
    assert_eq!(
        resolved.config.postgres.url.as_ref().unwrap().reveal(),
        "postgresql://file/db"
    );
    assert_eq!(
        resolved.warnings,
        [
            // Env pass: direct bindings first, `_FILE` bindings after.
            ConfigWarning {
                supplied: "LIBREDEV_SESSION_TOKEN_TTL".to_owned(),
                canonical: "LIBREDEV_SESSION_DURATION".to_owned(),
                source: ValueSource::Env,
            },
            ConfigWarning {
                supplied: "LIBREDEV_POSTGRES_URL_FILE".to_owned(),
                canonical: "LIBREDEV_PG_CONNECTION_URL_FILE".to_owned(),
                source: ValueSource::Env,
            },
            ConfigWarning {
                supplied: "--prometheus-address".to_owned(),
                canonical: "--metrics-address".to_owned(),
                source: ValueSource::Flag,
            },
        ]
    );

    // Warnings are structured, name the canonical name, and never carry the
    // supplied value (spec 17 section 2.5: nothing secrets-bearing).
    let mut text = String::new();
    for warning in &resolved.warnings {
        text.push_str(&warning.to_string());
        text.push('\n');
    }
    assert!(text.contains("the canonical name is LIBREDEV_PG_CONNECTION_URL_FILE"));
    assert!(text.contains("the canonical name is --metrics-address"));
    for value in ["postgresql://file/db", "2h", "127.0.0.1:9220"] {
        assert!(!text.contains(value), "warning leaked {value:?}: {text}");
    }

    // A canonical-only resolve stays warning-free.
    let quiet = ConfigLoader::new()
        .env("LIBREDEV_PG_CONNECTION_URL", "postgresql://db/libredev")
        .env("LIBREDEV_METRICS_ADDRESS", "127.0.0.1:9121")
        .resolve()
        .expect("canonical names load");
    assert!(quiet.warnings.is_empty(), "{:?}", quiet.warnings);
}

#[test]
fn tls_client_auth_parses_from_file_env_and_flag() {
    let cases = [
        ("none", TlsClientAuth::None),
        ("request", TlsClientAuth::Request),
        ("require-any", TlsClientAuth::RequireAny),
        ("verify-if-given", TlsClientAuth::VerifyIfGiven),
        ("require-and-verify", TlsClientAuth::RequireAndVerify),
    ];
    for (value, expected) in cases {
        let file = TempFile::new(
            "tls-client-auth",
            &format!(
                "[tls]\ncert_file = \"cert.pem\"\nkey_file = \"key.pem\"\nclient_auth = \"{value}\"\n"
            ),
        );
        let from_file = ConfigLoader::new()
            .config_path(file.path())
            .load()
            .unwrap_or_else(|error| panic!("{value}: {error}"));
        assert_eq!(from_file.tls.unwrap().client_auth, expected);
        let from_env = ConfigLoader::new()
            .env("LIBREDEV_TLS_CLIENT_AUTH", value)
            .load()
            .unwrap_or_else(|error| panic!("{value} env: {error}"));
        assert_eq!(from_env.tls.unwrap().client_auth, expected);
        let from_flag = ConfigLoader::new()
            .flag("tls-client-auth", value)
            .load()
            .unwrap_or_else(|error| panic!("{value} flag: {error}"));
        assert_eq!(from_flag.tls.unwrap().client_auth, expected);
    }
}

#[test]
fn tls_client_auth_rejects_unknown_values_on_every_surface() {
    for value in [
        "off",
        "require",
        "RequireAndVerify",
        "require_and_verify",
        "",
    ] {
        let file = TempFile::new(
            "tls-client-auth-bad",
            &format!(
                "[tls]\ncert_file = \"c.pem\"\nkey_file = \"k.pem\"\nclient_auth = \"{value}\"\n"
            ),
        );
        assert!(
            matches!(
                ConfigLoader::new().config_path(file.path()).load(),
                Err(ConfigError::Toml { .. })
            ),
            "file value {value:?} must be rejected"
        );
        let error = ConfigLoader::new()
            .env("LIBREDEV_TLS_CLIENT_AUTH", value)
            .load()
            .expect_err("env value must be rejected");
        assert!(
            matches!(&error, ConfigError::InvalidValue { key, value: got, .. }
                if key == "LIBREDEV_TLS_CLIENT_AUTH" && got == value),
            "{error}"
        );
        assert!(
            matches!(
                ConfigLoader::new().flag("tls-client-auth", value).load(),
                Err(ConfigError::InvalidValue { .. })
            ),
            "flag value {value:?} must be rejected"
        );
    }
}

#[test]
fn tls_client_ca_file_parses_from_file_env_and_flag() {
    let file = TempFile::new(
        "tls-client-ca-file",
        "[tls]\ncert_file = \"cert.pem\"\nkey_file = \"key.pem\"\nclient_ca_file = \"/etc/tls/client-ca.pem\"\n",
    );
    let from_file = ConfigLoader::new().config_path(file.path()).load().unwrap();
    assert_eq!(
        from_file.tls.unwrap().client_ca_file,
        Some(PathBuf::from("/etc/tls/client-ca.pem"))
    );
    let from_env = ConfigLoader::new()
        .env("LIBREDEV_TLS_CLIENT_CA_FILE", "/etc/tls/client-ca.pem")
        .load()
        .unwrap();
    assert_eq!(
        from_env.tls.unwrap().client_ca_file,
        Some(PathBuf::from("/etc/tls/client-ca.pem"))
    );
    let from_flag = ConfigLoader::new()
        .flag("tls-client-ca-file", "/etc/tls/client-ca.pem")
        .load()
        .unwrap();
    assert_eq!(
        from_flag.tls.unwrap().client_ca_file,
        Some(PathBuf::from("/etc/tls/client-ca.pem"))
    );
}

#[test]
fn tls_client_ca_file_required_for_verifying_policies() {
    fn tls_base() -> ServerConfig {
        ConfigLoader::new()
            .env("LIBREDEV_PG_CONNECTION_URL", "postgresql://db/libredev")
            .env("LIBREDEV_TLS_CERT_FILE", "/etc/tls/cert.pem")
            .env("LIBREDEV_TLS_KEY_FILE", "/etc/tls/key.pem")
            .load()
            .unwrap()
    }

    for policy in [
        TlsClientAuth::VerifyIfGiven,
        TlsClientAuth::RequireAndVerify,
    ] {
        let mut config = tls_base();
        config.tls.as_mut().unwrap().client_auth = policy;
        let ConfigError::Validation { problems } = config.validate().unwrap_err() else {
            panic!("{policy:?} without a client CA file must fail validation");
        };
        assert!(
            problems.iter().any(|problem| {
                problem.contains("tls.client_ca_file is required when tls.client_auth is")
                    && problem.contains(policy.as_str())
            }),
            "{problems:?}"
        );
        config.tls.as_mut().unwrap().client_ca_file = Some(PathBuf::from("/etc/tls/client-ca.pem"));
        config
            .validate()
            .unwrap_or_else(|error| panic!("{policy:?} with a client CA file: {error}"));
    }

    for policy in [
        TlsClientAuth::None,
        TlsClientAuth::Request,
        TlsClientAuth::RequireAny,
    ] {
        let mut config = tls_base();
        config.tls.as_mut().unwrap().client_auth = policy;
        config
            .validate()
            .unwrap_or_else(|error| panic!("{policy:?} without a client CA file: {error}"));
    }

    // An inert CA bundle under `none` stays valid: operators may stage the
    // file before flipping the policy.
    let mut config = tls_base();
    config.tls.as_mut().unwrap().client_ca_file = Some(PathBuf::from("/etc/tls/client-ca.pem"));
    config.validate().unwrap();
}

#[test]
fn devcontainers_defaults_are_fail_closed() {
    let config = ServerConfig::default();
    assert!(!config.devcontainers_enabled);
    assert_eq!(config.devcontainers_docker_host, "");
    assert_eq!(
        config.devcontainers_registry_allowlist,
        vec!["docker.io", "ghcr.io", "mcr.microsoft.com"]
    );
    assert_eq!(config.devcontainers_registry_denylist, Vec::<String>::new());
    assert_eq!(config.devcontainers_max_containers_per_workspace, 8);
    assert!(!config.devcontainers_gpu_enabled);
    assert_eq!(config.devcontainers_child_cpu_default_milli, 0);
    assert_eq!(config.devcontainers_child_cpu_max_milli, 0);
    assert_eq!(config.devcontainers_child_memory_default_mb, 0);
    assert_eq!(config.devcontainers_child_memory_max_mb, 0);
    assert!(config.devcontainers_agent_binary.is_none());
}

#[test]
fn devcontainers_env_and_toml_bindings_resolve() {
    let file = TempFile::new(
        "devcontainers",
        r"
devcontainers_enabled = true
devcontainers_max_containers_per_workspace = 4
",
    );
    let resolved = ConfigLoader::new()
        .config_path(file.path())
        .env(
            "LIBREDEV_DEVCONTAINERS_REGISTRY_ALLOWLIST",
            "docker.io, quay.io",
        )
        .env("LIBREDEV_DEVCONTAINERS_DOCKER_HOST", "/run/docker.sock")
        .env("LIBREDEV_DEVCONTAINERS_CHILD_CPU_MAX_MILLI", "4000")
        .env(
            "LIBREDEV_DEVCONTAINERS_AGENT_BINARY",
            "/usr/local/bin/libredev_agent",
        )
        .flag("devcontainers-gpu-enabled", "true")
        .resolve()
        .expect("resolves");
    assert!(resolved.config.devcontainers_enabled);
    assert_eq!(
        resolved.config.devcontainers_docker_host,
        "/run/docker.sock"
    );
    assert_eq!(
        resolved.config.devcontainers_registry_allowlist,
        vec!["docker.io", "quay.io"]
    );
    assert_eq!(
        resolved.config.devcontainers_max_containers_per_workspace,
        4
    );
    assert!(resolved.config.devcontainers_gpu_enabled);
    assert_eq!(resolved.config.devcontainers_child_cpu_max_milli, 4000);
    assert_eq!(
        resolved.config.devcontainers_agent_binary.as_deref(),
        Some("/usr/local/bin/libredev_agent")
    );
    assert_eq!(
        source(&resolved, "devcontainers-agent-binary").source,
        ValueSource::Env
    );
    assert_eq!(
        source(&resolved, "devcontainers-enabled").source,
        ValueSource::File
    );
    assert_eq!(
        source(&resolved, "devcontainers-registry-allowlist").source,
        ValueSource::Env
    );
    assert_eq!(
        source(&resolved, "devcontainers-gpu-enabled").source,
        ValueSource::Flag
    );

    // An empty allowlist is "deny everything", not "allow everything":
    // the empty env value still resolves to an empty list.
    let deny_all = ConfigLoader::new()
        .env("LIBREDEV_DEVCONTAINERS_REGISTRY_ALLOWLIST", "")
        .load()
        .expect("empty list resolves");
    assert_eq!(
        deny_all.devcontainers_registry_allowlist,
        Vec::<String>::new()
    );

    // Rendering round-trips the new keys.
    let round =
        ServerConfig::from_toml_str(&resolved.config.to_toml_string().expect("render"), None)
            .expect("round trip");
    assert_eq!(round, resolved.config);
}

#[test]
fn devcontainers_validation_names_the_knobs() {
    let mut config = ServerConfig::default();
    config.postgres.url = Some(SecretString::new("postgresql://db/test"));
    config.validate().expect("defaults validate");

    config.devcontainers_docker_host = "tcp://docker:2375".to_owned();
    let ConfigError::Validation { problems } = config.validate().unwrap_err() else {
        panic!("a tcp docker host must fail validation");
    };
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("devcontainers_docker_host")),
        "{problems:?}"
    );
    config.devcontainers_docker_host = "unix:///run/docker.sock".to_owned();
    config.validate().expect("unix url validates");
    config.devcontainers_docker_host = String::new();

    config.devcontainers_child_cpu_default_milli = 8_000;
    config.devcontainers_child_cpu_max_milli = 4_000;
    let ConfigError::Validation { problems } = config.validate().unwrap_err() else {
        panic!("a default above its cap must fail validation");
    };
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("devcontainers_child_cpu_default_milli")),
        "{problems:?}"
    );
    config.devcontainers_child_cpu_default_milli = 0;

    config.devcontainers_child_memory_max_mb = -1;
    let ConfigError::Validation { problems } = config.validate().unwrap_err() else {
        panic!("a negative cap must fail validation");
    };
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("devcontainers_child_memory_max_mb")),
        "{problems:?}"
    );
}
