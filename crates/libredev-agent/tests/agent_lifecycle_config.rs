mod agent_lifecycle_common;

use std::collections::{BTreeMap, HashMap};

use agent_lifecycle_common::{TempDir, VALID_TOKEN, config};
use libredev_agent::AgentConfig;
use libredev_agent::config::{ConfigError, command_environment, script_bin_dir};
use libredev_agent_api::{Manifest, SecretSpec};

#[test]
fn bootstrap_rejects_noncanonical_agent_tokens() {
    assert!(config_with_token(VALID_TOKEN).is_ok());
    let mut plus_in_secret = VALID_TOKEN.to_owned();
    plus_in_secret.pop();
    plus_in_secret.push('+');
    let short_secret = VALID_TOKEN[..VALID_TOKEN.len() - 1].to_owned();
    for invalid in [
        "ldv_ag_x_y".to_owned(),
        VALID_TOKEN.replace("ldv_ag_", "ldv_pat_"),
        plus_in_secret,
        short_secret,
    ] {
        assert!(matches!(
            config_with_token(&invalid),
            Err(ConfigError::InvalidToken)
        ));
    }
}

#[test]
fn command_environment_uses_canonical_names_and_binding_precedence() {
    let dir = TempDir::new("command-environment");
    let cfg = config(dir.path());
    let manifest = environment_manifest();
    let inherited = inherited_environment();

    let env = command_environment(&cfg, &manifest, &inherited);
    assert_eq!(env.get("LIBREDEV").map(String::as_str), Some("true"));
    assert_eq!(
        env.get("LIBREDEV_WORKSPACE_NAME").map(String::as_str),
        Some("inherited-workspace")
    );
    assert_eq!(
        env.get("LIBREDEV_AGENT_NAME").map(String::as_str),
        Some("agent-a")
    );
    assert!(!env.contains_key("LIBREDEV_WORKSPACE_AGENT_NAME"));
    assert_eq!(
        env.get("LIBREDEV_WORKSPACE_OWNER_NAME").map(String::as_str),
        Some("owner-a")
    );
    assert_eq!(
        env.get("LIBREDEV_WORKSPACE_BUILD_ID").map(String::as_str),
        Some("build-a")
    );
    assert_eq!(
        env.get("LIBREDEV_WORKSPACE_TEMPLATE_ID")
            .map(String::as_str),
        Some("template-id")
    );
    assert_eq!(
        env.get("EXPANDED").map(String::as_str),
        Some("inherited-workspace/agent-a")
    );
    assert_eq!(env.get("TRAILING").map(String::as_str), Some("value-$"));
    assert_eq!(
        env.get("UNCLOSED").map(String::as_str),
        Some("value-${LIBREDEV_WORKSPACE_NAME")
    );
    assert_eq!(env.get("SHARED").map(String::as_str), Some("manifest"));
    assert_eq!(
        env.get("RAW_SECRET").map(String::as_str),
        Some("$LIBREDEV_WORKSPACE_NAME")
    );
    assert!(!env.contains_key("FILE_SECRET"));
    assert_eq!(
        env.get("LIBREDEV_AGENT_TOKEN").map(String::as_str),
        Some(VALID_TOKEN)
    );
    assert_eq!(
        env.get("LIBREDEV_AGENT_URL").map(String::as_str),
        Some("https://control.example")
    );
    assert_eq!(
        env.get("LIBREDEV_AGENT_ALLOW_INSECURE").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        env.get("LIBREDEV_AGENT_MESH_KEY_FILE").map(String::as_str),
        Some("/inherited/key")
    );
    assert_eq!(
        env.get("PATH").map(String::as_str),
        Some(
            format!(
                "{}:/usr/bin:/manifest/bin",
                script_bin_dir(dir.path()).display()
            )
            .as_str()
        )
    );
}

fn environment_manifest() -> Manifest {
    Manifest {
        agent_name: "agent-a".to_owned(),
        owner_username: "owner-a".to_owned(),
        workspace_id: "workspace-id".to_owned(),
        workspace_name: "manifest-workspace".to_owned(),
        workspace_build_id: "build-a".to_owned(),
        template_id: "template-id".to_owned(),
        template_name: "template-a".to_owned(),
        environment_variables: BTreeMap::from([
            ("PATH".to_owned(), "$PATH:/manifest/bin".to_owned()),
            (
                "EXPANDED".to_owned(),
                "${LIBREDEV_WORKSPACE_NAME}/$LIBREDEV_AGENT_NAME".to_owned(),
            ),
            ("TRAILING".to_owned(), "value-$".to_owned()),
            (
                "UNCLOSED".to_owned(),
                "value-${LIBREDEV_WORKSPACE_NAME".to_owned(),
            ),
            ("SHARED".to_owned(), "manifest".to_owned()),
            (
                "LIBREDEV_AGENT_TOKEN".to_owned(),
                "manifest-token".to_owned(),
            ),
            (
                "LIBREDEV_AGENT_URL".to_owned(),
                "http://manifest.example".to_owned(),
            ),
            (
                "LIBREDEV_AGENT_ALLOW_INSECURE".to_owned(),
                "false".to_owned(),
            ),
            (
                "LIBREDEV_AGENT_MESH_KEY_FILE".to_owned(),
                "/manifest/key".to_owned(),
            ),
        ]),
        secrets: vec![
            SecretSpec {
                name: "RAW_SECRET".to_owned(),
                value: "$LIBREDEV_WORKSPACE_NAME".to_owned(),
                file_path: String::new(),
            },
            SecretSpec {
                name: "LIBREDEV_AGENT_TOKEN".to_owned(),
                value: "secret-token".to_owned(),
                file_path: String::new(),
            },
            SecretSpec {
                name: "FILE_SECRET".to_owned(),
                value: "file-contents".to_owned(),
                file_path: "/tmp/secret".to_owned(),
            },
        ],
        ..Manifest::default()
    }
}

fn inherited_environment() -> HashMap<String, String> {
    HashMap::from([
        ("PATH".to_owned(), "/usr/bin".to_owned()),
        (
            "LIBREDEV_WORKSPACE_NAME".to_owned(),
            "inherited-workspace".to_owned(),
        ),
        ("SHARED".to_owned(), "inherited".to_owned()),
        (
            "LIBREDEV_AGENT_MESH_KEY_FILE".to_owned(),
            "/inherited/key".to_owned(),
        ),
    ])
}

fn config_with_token(token: &str) -> Result<AgentConfig, ConfigError> {
    let token = token.to_owned();
    AgentConfig::from_lookup(move |key| match key {
        "LIBREDEV_AGENT_URL" => Some("https://control.example".to_owned()),
        "LIBREDEV_AGENT_TOKEN" => Some(token.clone()),
        _ => None,
    })
}
