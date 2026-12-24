//! Independently written provider-kind adapters for Azure DevOps.
//!
//! Two kinds share the Azure DevOps REST surface but differ in who issues
//! the token:
//!
//! * `azure-devops` — Azure DevOps' own OAuth2 authorization-code endpoint
//!   on `app.vssps.visualstudio.com` (hosted) or `/_oauth/*` on a
//!   self-managed Azure DevOps Server.
//! * `azure-devops-entra` — Microsoft Entra ID issues the token for the
//!   fixed Azure DevOps backend application, so the authorization endpoint
//!   is tenant-scoped (`login.microsoftonline.com/{tenant}/…`).
//!
//! Like Bitbucket, neither kind models private-repository access through
//! per-account app installations, so both stay non-installable. The token
//! endpoints are declared through the same validated `KindProfile` policy as
//! every other kind.

use super::provider::KindProfile;

/// Well-known Azure DevOps backend application id (first-party). The Entra
/// adapter requests `.default` scope for exactly this resource (see
/// `ENTRA_PROFILE.scopes`) so the issued token is accepted by the DevOps
/// REST API. Kept as documentation of the literal scope below.
#[expect(dead_code, reason = "documents the app id embedded in the scope")]
const AZURE_DEVOPS_BACKEND_APP_ID: &str = "499b84ac-1321-427f-aa17-267ca6975798";

pub(crate) const DEVOPS_DISPLAY_NAME: &str = "Azure DevOps";
pub(crate) const ENTRA_DISPLAY_NAME: &str = "Azure DevOps (Entra ID)";

pub(crate) fn devops_profile() -> KindProfile {
    KindProfile {
        display_name: DEVOPS_DISPLAY_NAME,
        default_auth_url: "https://app.vssps.visualstudio.com/oauth2/authorize",
        default_token_url: "https://app.vssps.visualstudio.com/oauth2/token",
        // `connectionData` resolves the token owner without extra scopes.
        // The profile projection stays empty because the identity is nested;
        // validation still proves the token end-to-end.
        default_validate_url: Some(
            "https://app.vssps.visualstudio.com/_apis/connectionData?connectData=OnlyMyInfo",
        ),
        default_revoke_url: Some("https://app.vssps.visualstudio.com/oauth2/revoke"),
        default_api_base_url: "https://app.vssps.visualstudio.com/_apis",
        scopes: &["vso.code", "vso.profile"],
        requires_configured_auth: false,
        // A custom `auth_url` marks a self-managed Azure DevOps Server: the
        // OAuth and REST surface move onto that origin together.
        derivation: Some(super::provider::DerivationPaths {
            token_path: Some("/_oauth/token"),
            api_path: Some("/_apis"),
            validate_path: Some("/_apis/connectionData"),
            // Self-managed Azure DevOps Server documents no token-revoke
            // endpoint; unlink stays local-only there.
            revoke_path: None,
            install_path: None,
        }),
        token_sibling_of_auth: false,
        // Azure DevOps' hosted OAuth2 token endpoint requires confidential
        // client credentials over HTTP Basic. The flag records the endpoint
        // policy; the shared OAuth transport owner adopts it when rotating
        // the exchange lane (see reports/external-provider-compatibility-installations.md).
        token_uses_basic_auth: true,
        app_installable: false,
        default_install_url: None,
        installations_suffix: None,
    }
}

pub(crate) fn entra_profile() -> KindProfile {
    KindProfile {
        display_name: ENTRA_DISPLAY_NAME,
        // The `common` tenant is the safe cloud default; operators pin their
        // tenant by configuring `auth_url` (path-scoped, see derivation).
        default_auth_url: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        default_token_url: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        default_validate_url: Some(
            "https://app.vssps.visualstudio.com/_apis/connectionData?connectData=OnlyMyInfo",
        ),
        // Entra has no symmetric form-encoded revoke endpoint for issued
        // access tokens; revocation is an administrative session action.
        default_revoke_url: None,
        // DevOps REST stays on the first-party host even when the tenant
        // authorization host is pinned, so nothing derives from the origin.
        default_api_base_url: "https://app.vssps.visualstudio.com/_apis",
        // `{Azure DevOps backend app id}/.default` — the documented
        // resource scope for first-party DevOps tokens.
        scopes: &["499b84ac-1321-427f-aa17-267ca6975798/.default"],
        requires_configured_auth: false,
        // The tenant lives in the authorization URL's *path*, which the
        // origin-based derivation drops; the token URL is instead derived
        // as the `authorize`→`token` sibling of the configured endpoint.
        derivation: None,
        token_sibling_of_auth: true,
        // Entra accepts standard `client_secret_post` bodies.
        token_uses_basic_auth: false,
        app_installable: false,
        default_install_url: None,
        installations_suffix: None,
    }
}

#[cfg(test)]
mod tests {
    use url::Url;

    use libredev_config::ExternalAuthConfig;

    use super::super::ExternalAuthError;
    use super::super::provider::Provider;

    fn access_url() -> Url {
        Url::parse("https://control.example.com").expect("access URL")
    }

    fn config(kind: &str) -> ExternalAuthConfig {
        ExternalAuthConfig {
            id: "git".to_owned(),
            provider_type: kind.to_owned(),
            client_id: "client".to_owned(),
            client_secret: libredev_config::SecretString::new("secret-marker"),
            allow_private_networks: true,
            ..ExternalAuthConfig::default()
        }
    }

    #[test]
    fn devops_defaults_target_the_hosted_oauth_surface() {
        let provider =
            Provider::new(&config("azure-devops"), Some(&access_url())).expect("azure devops");
        assert_eq!(
            provider.auth_url.as_str(),
            "https://app.vssps.visualstudio.com/oauth2/authorize"
        );
        assert_eq!(
            provider.token_url.as_str(),
            "https://app.vssps.visualstudio.com/oauth2/token"
        );
        assert_eq!(
            provider.revoke_url.as_ref().expect("revoke").as_str(),
            "https://app.vssps.visualstudio.com/oauth2/revoke"
        );
        assert_eq!(
            provider.api_base_url.as_str(),
            "https://app.vssps.visualstudio.com/_apis"
        );
        assert!(provider.token_uses_basic_auth);
        assert!(!provider.metadata().app_installable);
        assert_eq!(provider.display_name, "Azure DevOps");
        assert!(!format!("{provider:?}").contains("secret-marker"));
    }

    #[test]
    fn devops_server_derives_endpoints_from_the_configured_origin() {
        let mut config = config("azure-devops");
        config.auth_url = "https://azure.corp.example/oauth2/authorize".to_owned();
        let provider = Provider::new(&config, Some(&access_url()))
            .expect("self-managed azure devops server");
        assert_eq!(
            provider.token_url.as_str(),
            "https://azure.corp.example/_oauth/token"
        );
        assert_eq!(
            provider.api_base_url.as_str(),
            "https://azure.corp.example/_apis"
        );
        assert_eq!(
            provider.validate_url.as_ref().expect("validate").as_str(),
            "https://azure.corp.example/_apis/connectionData"
        );
        // Self-managed Azure DevOps Server exposes no documented revoke
        // endpoint; the cloud default must not leak onto the deployment.
        assert!(provider.revoke_url.is_none());
    }

    #[test]
    fn entra_defaults_use_the_common_tenant_and_devops_backend_scope() {
        let provider =
            Provider::new(&config("azure-devops-entra"), Some(&access_url())).expect("entra");
        assert_eq!(
            provider.auth_url.as_str(),
            "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
        );
        assert_eq!(provider.scopes, ["499b84ac-1321-427f-aa17-267ca6975798/.default"]);
        // The DevOps resource host never follows the tenant origin.
        assert_eq!(
            provider.api_base_url.as_str(),
            "https://app.vssps.visualstudio.com/_apis"
        );
        assert!(provider.revoke_url.is_none());
        assert!(!provider.token_uses_basic_auth);
    }

    #[test]
    fn entra_pinned_tenant_derives_the_token_sibling_not_the_api_origin() {
        let mut config = config("azure-devops-entra");
        config.auth_url =
            "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/authorize"
                .to_owned();
        let provider = Provider::new(&config, Some(&access_url())).expect("tenant-pinned entra");
        assert_eq!(
            provider.token_url.as_str(),
            "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token"
        );
        // Origin-path derivation would have wrongly pointed the API at
        // login.microsoftonline.com; the first-party host is retained.
        assert_eq!(
            provider.api_base_url.as_str(),
            "https://app.vssps.visualstudio.com/_apis"
        );
    }

    #[test]
    fn entra_rejects_an_authorization_endpoint_without_a_token_sibling() {
        let mut config = config("azure-devops-entra");
        config.auth_url = "https://login.microsoftonline.com/contoso/custom-flow".to_owned();
        let error = Provider::new(&config, Some(&access_url()))
            .expect_err("a tenant host with no authorize sibling needs an explicit token_url");
        assert!(matches!(error, ExternalAuthError::Configuration(_)));
        assert!(!error.to_string().contains("secret-marker"));
    }

    #[test]
    fn entra_accepts_an_explicit_token_endpoint() {
        let mut config = config("azure-devops-entra");
        config.auth_url = "https://login.microsoftonline.com/contoso/custom-flow".to_owned();
        config.token_url = "https://login.microsoftonline.com/contano/oauth2/v2.0/token".to_owned();
        let provider =
            Provider::new(&config, Some(&access_url())).expect("explicit token endpoint");
        assert_eq!(
            provider.token_url.as_str(),
            "https://login.microsoftonline.com/contano/oauth2/v2.0/token"
        );
    }

    #[test]
    fn adapters_are_never_app_installable() {
        for kind in ["azure-devops", "azure-devops-entra"] {
            let provider = Provider::new(&config(kind), Some(&access_url())).expect("provider");
            let metadata = provider.metadata();
            assert!(!metadata.app_installable);
            assert!(metadata.app_install_url.is_empty());
            assert!(provider.app_installations_url().is_none());
        }
    }
}
