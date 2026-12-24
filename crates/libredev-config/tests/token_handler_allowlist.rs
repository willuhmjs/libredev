use libredev_config::{ConfigLoader, SecretString, ServerConfig, TokenHandlerAllowlist};

const VALID_HANDLER: &str = "vscode://coder.coder-remote/open";

#[test]
fn defaults_to_no_handlers_and_loads_toml_env_and_flag() {
    let defaults = ServerConfig::default();
    assert!(defaults.token_handler_allowlist.is_empty());

    let from_toml = ServerConfig::from_toml_str(
        "token_handler_allowlist = [\"VSCode://Coder.Coder-Remote/open\"]",
        None,
    )
    .expect("TOML allowlist");
    assert_eq!(
        from_toml.token_handler_allowlist.as_slice(),
        [VALID_HANDLER]
    );

    let from_env = ConfigLoader::new()
        .env(
            "LIBREDEV_TOKEN_HANDLER_ALLOWLIST",
            "VSCode://Coder.Coder-Remote/open,cursor://coder.coder-remote",
        )
        .load()
        .expect("environment allowlist");
    assert_eq!(
        from_env.token_handler_allowlist.as_slice(),
        [VALID_HANDLER, "cursor://coder.coder-remote"]
    );

    let from_flag = ConfigLoader::new()
        .flag("token-handler-allowlist", "jetbrains://gateway/coder")
        .load()
        .expect("flag allowlist");
    assert_eq!(
        from_flag.token_handler_allowlist.as_slice(),
        ["jetbrains://gateway/coder"]
    );
}

#[test]
fn validation_normalizes_and_deduplicates_without_echoing_input() {
    let allowlist = TokenHandlerAllowlist::new([
        "VSCode://Coder.Coder-Remote/open",
        VALID_HANDLER,
        "vscode://coder.coder-remote",
    ])
    .expect("valid handlers");
    assert_eq!(
        allowlist.as_slice(),
        [VALID_HANDLER, "vscode://coder.coder-remote"]
    );
    allowlist.validate().expect("normalized invariant");

    for invalid in [
        "https://coder.coder-remote/open",
        "vscode://user:password@coder.coder-remote/open",
        "vscode://@coder.coder-remote/open",
        "vscode://user%40coder.coder-remote/open",
        "vscode://coder.coder-remote/open?token=secret",
        "vscode://coder.coder-remote/open#fragment",
        "vscode://coder.coder-remote/open%20",
        "coder.coder-remote",
        "not a url",
    ] {
        let error = TokenHandlerAllowlist::new([invalid])
            .expect_err("invalid handler must be rejected")
            .to_string();
        assert!(!error.contains(invalid), "error echoed input: {error}");
    }

    let error = ServerConfig::from_toml_str(
        "token_handler_allowlist = [\"vscode://user:password@coder.coder-remote/open\"]",
        None,
    )
    .expect_err("credential-bearing TOML must fail")
    .to_string();
    assert!(
        !error.contains("password"),
        "parse error leaked credentials: {error}"
    );

    let error = ConfigLoader::new()
        .env(
            "LIBREDEV_TOKEN_HANDLER_ALLOWLIST",
            "vscode://user:password@coder.coder-remote/open",
        )
        .load()
        .expect_err("credential-bearing environment value must fail")
        .to_string();
    assert!(
        !error.contains("password"),
        "environment error leaked credentials: {error}"
    );
}

#[test]
fn debug_and_toml_only_contain_normalized_non_secret_values() {
    let mut config = ServerConfig::default();
    config.postgres.url = Some(SecretString::new("postgres://localhost/libredev"));
    config.token_handler_allowlist =
        TokenHandlerAllowlist::new(["VSCode://Coder.Coder-Remote/open"]).expect("valid handler");
    config.validate().expect("configuration validates");

    let debug = format!("{config:?}");
    let toml = config.to_toml_string().expect("render TOML");
    for surface in [&debug, &toml] {
        assert!(
            surface.contains(VALID_HANDLER),
            "missing safe value: {surface}"
        );
        assert!(
            !surface.contains("user:password"),
            "leaked credentials: {surface}"
        );
    }
}
