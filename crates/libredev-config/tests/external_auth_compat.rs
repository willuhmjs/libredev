//! External-auth provider configuration compatibility (the "reference
//! documents" lane): the accepted provider JSON/TOML shape must parse with
//! the installation extensions and the Bitbucket/Azure provider kinds,
//! secrets must keep their redaction contract, and the deliberate
//! `deny_unknown_fields` posture must keep rejecting both operator typos
//! *and* Coder-only key aliases — the schema mirrors Coder's setting but is
//! explicitly not drop-in reuse (`api_base_url` vs `api_url`,
//! `redirect_url` vs `oauth_callback`).
//!
//! Endpoint *policy* (HTTPS/userinfo/host shape) is enforced server-side by
//! the provider state, not here; these fixtures pin only the schema layer.

use libredev_config::{ExternalAuthConfig, ServerConfig};

/// The reference provider document in the accepted LibreDev shape (the
/// key names this schema actually carries). Reused by the tests below.
const REFERENCE_DOCUMENT: &str = r#"[
    {
        "id": "github",
        "type": "github",
        "auth_url": "https://github.com/login/oauth/authorize",
        "token_url": "https://github.com/login/oauth/access_token",
        "api_base_url": "https://api.github.com",
        "client_id": "Iv1.referencedoc",
        "client_secret": "reference-secret",
        "display_icon": "/icon/github.svg",
        "display_name": "GitHub",
        "scopes": ["read:org", "repo", "workflow"]
    },
    {
        "id": "gitlab",
        "type": "gitlab",
        "auth_url": "https://gitlab.com/oauth/authorize",
        "token_url": "https://gitlab.com/oauth/token",
        "api_base_url": "https://gitlab.com/api/v4",
        "client_id": "gitlab-app",
        "client_secret": "gitlab-secret",
        "validate_url": "https://gitlab.com/oauth/token/info",
        "revoke_url": "https://gitlab.com/oauth/revoke",
        "redirect_url": "https://control.example/api/v1/external-auth/gitlab/callback",
        "regex": "^https?://gitlab\\.com/.*$",
        "scopes": ["api", "read_repository", "write_repository"],
        "display_icon": "/icon/gitlab.svg",
        "display_name": "GitLab",
        "no_refresh": false
    }
]"#;

#[test]
fn reference_document_parses_with_inert_installation_defaults() {
    let providers: Vec<ExternalAuthConfig> =
        serde_json::from_str(REFERENCE_DOCUMENT).expect("reference document parses");
    assert_eq!(providers.len(), 2);
    assert_eq!(providers[0].id, "github");
    assert_eq!(providers[0].provider_type, "github");
    assert_eq!(providers[0].client_secret.reveal(), "reference-secret");
    // Documents that never mention the installation keys get the safe
    // (empty ⇒ provider-default policy, resolved server-side) values.
    for provider in &providers {
        assert!(provider.app_install_url.is_empty());
        assert!(provider.app_installations_url.is_empty());
    }
    assert_eq!(providers[1].revoke_url, "https://gitlab.com/oauth/revoke");
    assert_eq!(
        providers[1].redirect_url.as_deref(),
        Some("https://control.example/api/v1/external-auth/gitlab/callback")
    );
}

#[test]
fn reference_document_keeps_the_secret_redaction_contract() {
    let providers: Vec<ExternalAuthConfig> =
        serde_json::from_str(REFERENCE_DOCUMENT).expect("document parses");
    for rendered in [
        format!("{:?}", providers),
        serde_json::to_string(&providers).expect("serialize"),
    ] {
        assert!(
            !rendered.contains("reference-secret") && !rendered.contains("gitlab-secret"),
            "client secrets leaked: {rendered}"
        );
    }
}

#[test]
fn coder_only_aliases_are_rejected_not_half_imported() {
    // Deliberate compatibility claim (pinned): Coder's `api_url` and
    // `oauth_callback` are *not* silently accepted aliases. Reuse needs one
    // documented rename; `deny_unknown_fields` fails loudly at the key.
    let error = serde_json::from_str::<Vec<ExternalAuthConfig>>(
        r#"[{"id":"gh","type":"github","client_id":"c","api_url":"https://api.github.com"}]"#,
    )
    .expect_err("Coder-only api_url must name the key, not half-parse");
    assert!(error.to_string().contains("api_url"), "{error}");

    let error = serde_json::from_str::<Vec<ExternalAuthConfig>>(
        r#"[{"id":"gh","type":"github","client_id":"c","oauth_callback":"https://x.example/cb"}]"#,
    )
    .expect_err("Coder-only oauth_callback must name the key, not half-parse");
    assert!(error.to_string().contains("oauth_callback"), "{error}");
}

#[test]
fn extended_reference_document_parses_the_new_kinds_and_installation_keys() {
    const REFERENCE: &str = r#"[
        {
            "id": "ghe",
            "type": "github",
            "auth_url": "https://git.corp.example/login/oauth/authorize",
            "token_url": "https://git.corp.example/login/oauth/access_token",
            "client_id": "ghe-app",
            "client_secret": "ghe-secret",
            "app_install_url": "https://git.corp.example/apps/libredev/installations/new",
            "app_installations_url": "https://git.corp.example/api/v3/user/installations"
        },
        { "id": "bb-cloud", "type": "bitbucket-cloud", "client_id": "bb-key" },
        {
            "id": "bb-dc",
            "type": "bitbucket-server",
            "auth_url": "https://git.internal.example/plugins/servlet/oauth/authorize",
            "client_id": "bb-dc-key"
        },
        { "id": "ado", "type": "azure-devops", "client_id": "ado-app" },
        {
            "id": "ado-entra",
            "type": "azure-devops-entra",
            "auth_url": "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/authorize",
            "client_id": "entra-app"
        }
    ]"#;
    let providers: Vec<ExternalAuthConfig> =
        serde_json::from_str(REFERENCE).expect("extended reference document parses");
    assert_eq!(providers.len(), 5);
    let github = &providers[0];
    assert_eq!(
        github.app_install_url,
        "https://git.corp.example/apps/libredev/installations/new"
    );
    assert_eq!(
        github.app_installations_url,
        "https://git.corp.example/api/v3/user/installations"
    );
    for (config, kind) in providers[1..].iter().zip([
        "bitbucket-cloud",
        "bitbucket-server",
        "azure-devops",
        "azure-devops-entra",
    ]) {
        assert_eq!(config.provider_type, kind);
        // Cloud-shaped kinds leave the installation keys defaulted; the
        // schema never invents installation endpoints for them.
        assert!(config.app_install_url.is_empty());
        assert!(config.app_installations_url.is_empty());
    }
}

#[test]
fn toml_section_arrays_carry_the_same_shape() {
    let config = ServerConfig::from_toml_str(
        r#"
[[external_auth]]
id = "github"
type = "github"
client_id = "gh-key"
client_secret = "gh-secret"
app_install_url = "https://github.com/apps/libredev/installations/new"

[[external_auth]]
id = "bb-cloud"
type = "bitbucket-cloud"
client_id = "bb-key"
scopes = ["repository", "account"]
"#,
        None,
    )
    .expect("TOML provider array parses");
    assert_eq!(config.external_auth.len(), 2);
    assert_eq!(
        config.external_auth[0].app_install_url,
        "https://github.com/apps/libredev/installations/new"
    );
    assert_eq!(config.external_auth[1].provider_type, "bitbucket-cloud");
    assert_eq!(config.external_auth[1].scopes, ["repository", "account"]);
}

#[test]
fn deny_unknown_fields_still_fails_closed_on_typos() {
    // The accepted key set grew with the documented additions; unknown keys
    // must still be a boot error rather than a silently dropped setting.
    let error = serde_json::from_str::<Vec<ExternalAuthConfig>>(
        r#"[{"id":"gh","type":"github","client_id":"c","app_installurls":"https://x.example"}]"#,
    )
    .expect_err("typo'd installation key must be rejected");
    assert!(
        error.to_string().contains("app_installurls"),
        "error names the offending key: {error}"
    );

    let error = ServerConfig::from_toml_str(
        "[[external_auth]]\nid = \"gh\"\ntype = \"github\"\nclient_id = \"c\"\nnope = 1\n",
        None,
    )
    .expect_err("unknown TOML key inside a provider entry must be rejected");
    assert!(error.to_string().contains("nope"), "error names the key: {error}");
}

#[test]
fn defaults_keep_new_optional_endpoints_inert() {
    let config = ExternalAuthConfig::default();
    assert!(config.app_install_url.is_empty());
    assert!(config.app_installations_url.is_empty());
    // Round-tripping a default config preserves the inert values.
    let json = serde_json::to_string(&config).expect("serialize");
    let round: ExternalAuthConfig = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(round, config);
}
