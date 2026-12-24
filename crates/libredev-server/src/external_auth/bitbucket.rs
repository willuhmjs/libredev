//! Independently written provider-kind adapters for Bitbucket Cloud and
//! Bitbucket Data Center / Server.
//!
//! Each adapter is a pure endpoint/default policy table plus validation
//! notes; it performs no I/O. The shared `Provider`/`Defaults` machinery in
//! [`provider`](super::provider) parses every URL through the same SSRF and
//! host policy as the OAuth endpoints, so adapters only declare shape.
//!
//! Bitbucket has no GitHub-Apps-style per-account installation model for
//! OAuth consumers, so neither adapter is app-installable: private-repository
//! reachability is governed by the token's `repository` scope and the
//! administrator host regex, not by an installation list.

use super::provider::{DerivationPaths, KindProfile};

/// `bitbucket-cloud`: Atlassian's hosted service. OAuth2 authorization-code
/// lives on `bitbucket.org`, the REST API on `api.bitbucket.org`, so the
/// REST endpoints never derive from the authorization origin's path.
pub(crate) const CLOUD_DISPLAY_NAME: &str = "Bitbucket Cloud";

/// `bitbucket-server`: self-managed Bitbucket Data Center. Every endpoint is
/// deployment-specific, so `auth_url` (the server's base origin carrying
/// `/plugins/servlet/oauth/authorize`) is required; the remaining endpoints
/// derive from that origin.
pub(crate) const SERVER_DISPLAY_NAME: &str = "Bitbucket Data Center";

pub(crate) fn cloud_profile() -> KindProfile {
    KindProfile {
        display_name: CLOUD_DISPLAY_NAME,
        default_auth_url: "https://bitbucket.org/site/oauth2/authorize",
        default_token_url: "https://bitbucket.org/site/oauth2/access_token",
        // `GET /2.0/user` answers with the token owner's account; it is the
        // documented token-introspection endpoint for Bitbucket OAuth2.
        default_validate_url: Some("https://api.bitbucket.org/2.0/user"),
        // Bitbucket revokes consumer-level OAuth tokens through account
        // administration, not a token endpoint; unlink stays local-only.
        default_revoke_url: None,
        default_api_base_url: "https://api.bitbucket.org/2.0",
        // `account` lets the validate call resolve the login; `repository`
        // covers clone/push for https remotes.
        scopes: &["repository", "account"],
        requires_configured_auth: false,
        // A custom `auth_url` on the cloud kind is a proxy/mirror posture:
        // token and API keep the same derivation shape on that origin.
        derivation: Some(DerivationPaths {
            token_path: Some("/site/oauth2/access_token"),
            api_path: Some("/2.0"),
            validate_path: Some("/2.0/user"),
            revoke_path: None,
            install_path: None,
        }),
        token_sibling_of_auth: false,
        app_installable: false,
        default_install_url: None,
        installations_suffix: None,
    }
}

pub(crate) fn server_profile() -> KindProfile {
    KindProfile {
        display_name: SERVER_DISPLAY_NAME,
        // There is no canonical cloud host: `auth_url` must name the
        // deployment (`https://git.corp.example/plugins/servlet/oauth/authorize`).
        default_auth_url: "",
        default_token_url: "",
        // Bitbucket Data Center exposes no stable JSON "who am I" endpoint
        // for externally authorized users (`/plugins/servlet/applinks/whoami`
        // answers plain text). Validation stays disabled; token release
        // remains gated by the host policy and the origin check.
        default_validate_url: None,
        default_revoke_url: None,
        default_api_base_url: "",
        // Data Center's OAuth1 consumer model has no scope strings that map
        // onto this OAuth2 lane; the repository permission is granted on the
        // consumer itself, so the request asks for none.
        scopes: &[],
        requires_configured_auth: true,
        derivation: Some(DerivationPaths {
            token_path: Some("/plugins/servlet/oauth/access-token"),
            api_path: Some("/rest/api/1.0"),
            validate_path: None,
            revoke_path: None,
            install_path: None,
        }),
        token_sibling_of_auth: false,
        app_installable: false,
        default_install_url: None,
        installations_suffix: None,
    }
}

#[cfg(test)]
mod tests {
    use url::Url;

    use libredev_config::ExternalAuthConfig;

    use super::{cloud_profile, server_profile};
    use super::super::provider::Provider;
    use super::super::ExternalAuthError;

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
    fn cloud_defaults_target_the_hosted_endpoints() {
        let provider = Provider::new(&config("bitbucket-cloud"), Some(&access_url()))
            .expect("bitbucket cloud");
        assert_eq!(
            provider.auth_url.as_str(),
            "https://bitbucket.org/site/oauth2/authorize"
        );
        assert_eq!(
            provider.token_url.as_str(),
            "https://bitbucket.org/site/oauth2/access_token"
        );
        assert_eq!(
            provider
                .validate_url
                .as_ref()
                .expect("validate")
                .as_str(),
            "https://api.bitbucket.org/2.0/user"
        );
        assert_eq!(provider.api_base_url.as_str(), "https://api.bitbucket.org/2.0");
        assert!(provider.revoke_url.is_none());
        assert!(!provider.metadata().app_installable);
        assert_eq!(provider.display_name, "Bitbucket Cloud");
        assert!(!format!("{provider:?}").contains("secret-marker"));
    }

    #[test]
    fn cloud_authorizes_bitbucket_org_and_rejects_suffix_hosts() {
        let provider = Provider::new(&config("bitbucket-cloud"), Some(&access_url()))
            .expect("bitbucket cloud");
        assert!(
            provider
                .authorize_git_url("https://bitbucket.org/owner/repo.git")
                .is_ok()
        );
        assert!(
            provider
                .authorize_git_url("https://bitbucket.org.evil.example/owner/repo.git")
                .is_err()
        );
    }

    #[test]
    fn server_requires_an_explicit_deployment_auth_url() {
        let error = Provider::new(&config("bitbucket-server"), Some(&access_url()))
            .expect_err("a self-managed-only kind must not invent a cloud default");
        assert!(matches!(error, ExternalAuthError::Configuration(_)));
        assert!(!error.to_string().contains("secret-marker"));
    }

    #[test]
    fn server_derives_every_endpoint_from_the_configured_origin() {
        let mut config = config("bitbucket-server");
        config.auth_url = "https://git.corp.example/plugins/servlet/oauth/authorize".to_owned();
        let provider =
            Provider::new(&config, Some(&access_url())).expect("bitbucket server");
        assert_eq!(
            provider.token_url.as_str(),
            "https://git.corp.example/plugins/servlet/oauth/access-token"
        );
        assert_eq!(
            provider.api_base_url.as_str(),
            "https://git.corp.example/rest/api/1.0"
        );
        assert!(
            provider.validate_url.is_none(),
            "Data Center has no JSON whoami endpoint; validation stays off"
        );
        assert!(
            provider
                .authorize_git_url("https://git.corp.example/scm/team/repo.git")
                .is_ok()
        );
    }

    #[test]
    fn server_rejects_a_plain_http_deployment_without_the_opt_in() {
        let mut config = config("bitbucket-server");
        config.allow_private_networks = false;
        config.auth_url = "http://git.corp.example/plugins/servlet/oauth/authorize".to_owned();
        let error = Provider::new(&config, Some(&access_url()))
            .expect_err("plain http endpoints need allow_private_networks");
        assert!(matches!(error, ExternalAuthError::Configuration(_)));
    }

    #[test]
    fn adapters_are_never_app_installable() {
        for profile in [cloud_profile(), server_profile()] {
            assert!(!profile.app_installable);
            assert!(profile.default_install_url.is_none());
            assert!(profile.installations_suffix.is_none());
        }
    }
}
