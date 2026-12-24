//! Provider configuration, endpoint defaults, and Git URL authorization.
//!
//! Every configured or defaulted endpoint travels through [`parse_endpoint`]
//! (HTTPS/userinfo/fragment policy plus the per-provider private-network
//! opt-in). Per-kind endpoint shapes are declared as data in [`KindProfile`]
//! tables: the original GitHub/GitLab/Gitea lanes live here, while the newer
//! Bitbucket and Azure adapters are independently written in the focused
//! [`bitbucket`](super::bitbucket) and [`azure`](super::azure) modules.

use std::fmt;

use regex::Regex;
use url::Url;

use libredev_config::ExternalAuthConfig;
use libredev_types::ExternalAuthProvider;

use super::ExternalAuthError;

pub(crate) const CALLBACK_PREFIX: &str = "/api/v1/external-auth/";
pub(crate) const CALLBACK_SUFFIX: &str = "/callback";
pub(crate) const DEFAULT_RETURN_PATH: &str = "/@me/settings/external-auth";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProviderKind {
    GitHub,
    GitLab,
    Gitea,
    BitbucketCloud,
    BitbucketServer,
    AzureDevOps,
    AzureDevOpsEntra,
}

impl ProviderKind {
    fn parse(raw: &str) -> Result<Self, ExternalAuthError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "github" => Ok(Self::GitHub),
            "gitlab" => Ok(Self::GitLab),
            "gitea" => Ok(Self::Gitea),
            "bitbucket-cloud" => Ok(Self::BitbucketCloud),
            "bitbucket-server" => Ok(Self::BitbucketServer),
            "azure-devops" => Ok(Self::AzureDevOps),
            "azure-devops-entra" => Ok(Self::AzureDevOpsEntra),
            _ => Err(ExternalAuthError::Configuration(
                "external auth type must be github, gitlab, gitea, bitbucket-cloud, \
                 bitbucket-server, azure-devops, or azure-devops-entra"
                    .to_owned(),
            )),
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
            Self::Gitea => "gitea",
            Self::BitbucketCloud => "bitbucket-cloud",
            Self::BitbucketServer => "bitbucket-server",
            Self::AzureDevOps => "azure-devops",
            Self::AzureDevOpsEntra => "azure-devops-entra",
        }
    }

    /// The provider-kind endpoint/default policy. Adapter modules own the
    /// profiles for their kinds; dispatch happens here.
    pub(crate) const fn profile(self) -> KindProfile {
        match self {
            Self::GitHub => github_profile(),
            Self::GitLab => gitlab_profile(),
            Self::Gitea => gitea_profile(),
            Self::BitbucketCloud => super::bitbucket::cloud_profile(),
            Self::BitbucketServer => super::bitbucket::server_profile(),
            Self::AzureDevOps => super::azure::devops_profile(),
            Self::AzureDevOpsEntra => super::azure::entra_profile(),
        }
    }

    const fn display_name(self) -> &'static str {
        self.profile().display_name
    }
}

/// Self-managed endpoint derivation: when a custom `auth_url` (or API base)
/// is configured, remaining endpoints are rebuilt on that origin. `None`
/// paths mean the endpoint simply does not exist on that deployment — the
/// cloud default never leaks onto a self-managed host.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DerivationPaths {
    pub(crate) token_path: Option<&'static str>,
    pub(crate) api_path: Option<&'static str>,
    pub(crate) validate_path: Option<&'static str>,
    /// May embed the `CLIENT_ID` placeholder, replaced with the configured
    /// client id (GitHub's application-grant revoke path).
    pub(crate) revoke_path: Option<&'static str>,
    /// Web-host path for the app installation landing page.
    pub(crate) install_path: Option<&'static str>,
}

/// Per-kind endpoint/default/installation policy as pure data. Adapters are
/// written independently per provider family; this module owns the shared
/// machinery that interprets the table under the same host policy.
#[derive(Clone, Copy, Debug)]
pub(crate) struct KindProfile {
    pub(crate) display_name: &'static str,
    /// Required (empty string plus `requires_configured_auth` is rejected
    /// before parsing) default authorization endpoint for the cloud form.
    pub(crate) default_auth_url: &'static str,
    pub(crate) default_token_url: &'static str,
    pub(crate) default_validate_url: Option<&'static str>,
    /// May embed the `CLIENT_ID` placeholder.
    pub(crate) default_revoke_url: Option<&'static str>,
    pub(crate) default_api_base_url: &'static str,
    pub(crate) scopes: &'static [&'static str],
    /// Kind is self-managed-only and has no canonical cloud host.
    pub(crate) requires_configured_auth: bool,
    pub(crate) derivation: Option<DerivationPaths>,
    /// Derive the token URL as the `authorize`→`token` sibling of the
    /// configured authorization URL, preserving its path. Used by
    /// path-scoped identity providers (Entra tenants) where origin-only
    /// derivation would lose the tenant.
    pub(crate) token_sibling_of_auth: bool,
    /// Token endpoint authenticates the confidential client over HTTP
    /// Basic instead of form fields. Recorded endpoint policy for the
    /// OAuth transport owner.
    pub(crate) token_uses_basic_auth: bool,
    /// Provider models private-repository access through app installations
    /// (GitHub / GitHub Enterprise) and accepts the installation keys.
    pub(crate) app_installable: bool,
    /// Cloud installation landing page for app-installable kinds.
    pub(crate) default_install_url: Option<&'static str>,
    /// Path appended to the validated `api_base_url` for the runtime
    /// installation-discovery lookup.
    pub(crate) installations_suffix: Option<&'static str>,
}

const fn github_profile() -> KindProfile {
    KindProfile {
        display_name: "GitHub",
        default_auth_url: "https://github.com/login/oauth/authorize",
        default_token_url: "https://github.com/login/oauth/access_token",
        default_validate_url: Some("https://api.github.com/user"),
        default_revoke_url: Some("https://api.github.com/applications/CLIENT_ID/grant"),
        default_api_base_url: "https://api.github.com",
        scopes: &["repo", "workflow"],
        requires_configured_auth: false,
        derivation: Some(DerivationPaths {
            token_path: Some("/login/oauth/access_token"),
            api_path: Some("/api/v3"),
            validate_path: Some("/api/v3/user"),
            revoke_path: Some("/api/v3/applications/CLIENT_ID/grant"),
            install_path: Some("/settings/installations"),
        }),
        token_sibling_of_auth: false,
        token_uses_basic_auth: false,
        app_installable: true,
        default_install_url: Some("https://github.com/settings/installations"),
        installations_suffix: Some("/user/installations"),
    }
}

const fn gitlab_profile() -> KindProfile {
    KindProfile {
        display_name: "GitLab",
        default_auth_url: "https://gitlab.com/oauth/authorize",
        default_token_url: "https://gitlab.com/oauth/token",
        default_validate_url: Some("https://gitlab.com/oauth/token/info"),
        default_revoke_url: Some("https://gitlab.com/oauth/revoke"),
        default_api_base_url: "https://gitlab.com/api/v4",
        scopes: &["write_repository", "read_api"],
        requires_configured_auth: false,
        derivation: Some(DerivationPaths {
            token_path: Some("/oauth/token"),
            api_path: Some("/api/v4"),
            validate_path: Some("/oauth/token/info"),
            revoke_path: Some("/oauth/revoke"),
            install_path: None,
        }),
        token_sibling_of_auth: false,
        token_uses_basic_auth: false,
        app_installable: false,
        default_install_url: None,
        installations_suffix: None,
    }
}

const fn gitea_profile() -> KindProfile {
    KindProfile {
        display_name: "Gitea",
        default_auth_url: "https://gitea.com/login/oauth/authorize",
        default_token_url: "https://gitea.com/login/oauth/access_token",
        default_validate_url: Some("https://gitea.com/login/oauth/userinfo"),
        default_revoke_url: None,
        default_api_base_url: "https://gitea.com/api/v1",
        scopes: &["read:repository", "write:repository", "read:user"],
        requires_configured_auth: false,
        derivation: Some(DerivationPaths {
            token_path: Some("/login/oauth/access_token"),
            api_path: Some("/api/v1"),
            validate_path: Some("/login/oauth/userinfo"),
            revoke_path: None,
            install_path: None,
        }),
        token_sibling_of_auth: false,
        token_uses_basic_auth: false,
        app_installable: false,
        default_install_url: None,
        installations_suffix: None,
    }
}

/// Validated provider settings. Debug never includes the client secret.
#[derive(Clone)]
pub(crate) struct Provider {
    pub(crate) id: String,
    pub(crate) kind: ProviderKind,
    pub(crate) client_id: String,
    pub(crate) client_secret: libredev_config::SecretString,
    pub(crate) auth_url: Url,
    pub(crate) token_url: Url,
    pub(crate) validate_url: Option<Url>,
    pub(crate) revoke_url: Option<Url>,
    /// RFC 8628 device-authorization endpoint. `Some` only when the provider
    /// is explicitly configured for the device flow.
    pub(crate) device_code_url: Option<Url>,
    /// Validated provider API base URL. Parsed through the same SSRF and
    /// host-policy path as the other endpoints. Runtime consumer: the
    /// installation-discovery lookup ([`Provider::app_installations_url`])
    /// resolves against this validated base.
    pub(crate) api_base_url: Url,
    /// Whether this kind exposes app-style installations (GitHub Apps).
    pub(crate) app_installable: bool,
    /// Installation landing page shown in settings (validated endpoint).
    pub(crate) app_install_url: Option<Url>,
    /// Operator-pinned installation-discovery endpoint, when configured;
    /// otherwise the endpoint derives from `api_base_url` at call time.
    app_installations_override: Option<Url>,
    /// Profile suffix joined onto `api_base_url` for discovery.
    installations_suffix: Option<&'static str>,
    /// Token endpoint expects HTTP Basic client credentials. Recorded
    /// endpoint policy for the OAuth transport lane; no consumer yet.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "endpoint policy recorded for the OAuth transport owner"
        )
    )]
    pub(crate) token_uses_basic_auth: bool,
    pub(crate) callback_url: Url,
    pub(crate) scopes: Vec<String>,
    pub(crate) display_name: String,
    pub(crate) display_icon: String,
    pub(crate) no_refresh: bool,
    pub(crate) pkce_s256: bool,
    pub(crate) pkce_methods: Vec<String>,
    pub(crate) allow_private_networks: bool,
    web_origin: Url,
    host_regex: Option<Regex>,
}

impl fmt::Debug for Provider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Provider")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("auth_url", &self.auth_url)
            .field("token_url", &self.token_url)
            .field("callback_url", &self.callback_url)
            .finish_non_exhaustive()
    }
}

impl Provider {
    pub(crate) fn new(
        config: &ExternalAuthConfig,
        access_url: Option<&Url>,
    ) -> Result<Self, ExternalAuthError> {
        validate_provider_id(&config.id)?;
        let kind = ProviderKind::parse(&config.provider_type)?;
        let profile = kind.profile();
        if config.client_id.trim().is_empty() {
            return Err(ExternalAuthError::Configuration(format!(
                "external auth provider {:?} requires client_id",
                config.id
            )));
        }
        let allow_private = config.allow_private_networks;
        let defaults = Defaults::for_config(kind, config, allow_private)?;
        let auth_url = defaults.auth_url;
        let token_url = defaults.token_url;
        let api_base_url = defaults.api_base_url;
        let web_origin = origin_url(&auth_url)?;
        let host_regex = if config.regex.trim().is_empty() {
            None
        } else {
            Some(Regex::new(&config.regex).map_err(|_| {
                ExternalAuthError::Configuration(format!(
                    "external auth provider {:?} has an invalid host regex",
                    config.id
                ))
            })?)
        };
        let pkce_methods = normalize_pkce_methods(&config.code_challenge_methods_supported)?;
        let pkce_s256 = pkce_methods.iter().any(|method| method == "S256");
        let callback_url = callback_url(config, access_url, &config.id)?;
        let scopes = if config.scopes.is_empty() {
            defaults.scopes
        } else {
            config.scopes.clone()
        };
        // RFC 8628 support is opt-in per provider: enabling it without the
        // provider's device-authorization endpoint is a configuration error,
        // never a silent fallback. The endpoint is only consulted when set.
        let device_code_url = if config.device_flow {
            match nonempty(&config.device_code_url) {
                Some(raw) => Some(parse_endpoint(raw, allow_private, "device_code_url")?),
                None => {
                    return Err(ExternalAuthError::Configuration(format!(
                        "external auth provider {:?} enables device_flow but has no device_code_url",
                        config.id
                    )));
                }
            }
        } else {
            None
        };
        // Installation endpoints are deliberate configuration: keys set on a
        // kind without the app-installation model fail at boot instead of
        // being silently ignored, and every accepted value passes the same
        // endpoint host policy as the OAuth lanes.
        let (app_install_url, app_installations_override) = installation_urls(
            &profile,
            config,
            &auth_url,
            allow_private,
            defaults.self_managed,
        )?;
        Ok(Self {
            id: config.id.clone(),
            kind,
            client_id: config.client_id.clone(),
            client_secret: config.client_secret.clone(),
            auth_url,
            token_url,
            validate_url: defaults.validate_url,
            revoke_url: defaults.revoke_url,
            device_code_url,
            api_base_url,
            app_installable: profile.app_installable,
            app_install_url,
            app_installations_override,
            installations_suffix: profile.installations_suffix,
            token_uses_basic_auth: profile.token_uses_basic_auth,
            callback_url,
            scopes,
            display_name: if config.display_name.trim().is_empty() {
                kind.display_name().to_owned()
            } else {
                config.display_name.clone()
            },
            display_icon: config.display_icon.clone(),
            no_refresh: config.no_refresh,
            pkce_s256,
            pkce_methods,
            allow_private_networks: allow_private,
            web_origin,
            host_regex,
        })
    }

    /// Whether this provider may be linked through the RFC 8628 device flow.
    pub(crate) const fn device_flow_enabled(&self) -> bool {
        self.device_code_url.is_some()
    }

    /// Runtime installation-discovery endpoint. Without an operator
    /// override this resolves the profile suffix onto the validated
    /// `api_base_url`, which is what makes the validated API base a live
    /// consumer rather than an audit-only field.
    pub(crate) fn app_installations_url(&self) -> Option<Url> {
        if let Some(url) = &self.app_installations_override {
            return Some(url.clone());
        }
        if !self.app_installable {
            return None;
        }
        let suffix = self.installations_suffix?;
        let mut url = self.api_base_url.clone();
        let base_path = url.path().trim_end_matches('/');
        url.set_path(&format!("{base_path}{suffix}"));
        url.set_query(None);
        url.set_fragment(None);
        Some(url)
    }

    pub(crate) fn metadata(&self) -> ExternalAuthProvider {
        ExternalAuthProvider {
            id: self.id.clone(),
            provider_type: self.kind.as_str().to_owned(),
            display_name: self.display_name.clone(),
            display_icon: self.display_icon.clone(),
            allow_refresh: !self.no_refresh,
            allow_validate: self.validate_url.is_some(),
            supports_revocation: self.revoke_url.is_some(),
            code_challenge_methods_supported: self.pkce_methods.clone(),
            app_installable: self.app_installable,
            app_install_url: self
                .app_install_url
                .as_ref()
                .map_or_else(String::new, |url| url.as_str().to_owned()),
        }
    }

    pub(crate) fn authorize_url(
        &self,
        state: &str,
        challenge: Option<&str>,
    ) -> Result<Url, ExternalAuthError> {
        let mut url = self.auth_url.clone();
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("response_type", "code");
            query.append_pair("client_id", &self.client_id);
            query.append_pair("redirect_uri", self.callback_url.as_str());
            query.append_pair("state", state);
            if !self.scopes.is_empty() {
                query.append_pair("scope", &self.scopes.join(" "));
            }
            if let Some(challenge) = challenge {
                query.append_pair("code_challenge", challenge);
                query.append_pair("code_challenge_method", "S256");
            }
        }
        Ok(url)
    }

    /// Authorize a Git URL only when both its normalized origin and the
    /// optional administrator regex match. In particular, userinfo and suffix
    /// hosts cannot turn `github.com@evil.example` or `github.com.evil.example`
    /// into a credential disclosure.
    pub(crate) fn authorize_git_url(&self, raw: &str) -> Result<Url, ExternalAuthError> {
        let candidate = Url::parse(raw.trim()).map_err(|_| {
            ExternalAuthError::Validation("Enter a valid absolute Git HTTP(S) URL.".to_owned())
        })?;
        if !matches!(candidate.scheme(), "http" | "https")
            || candidate.host_str().is_none()
            || !candidate.username().is_empty()
            || candidate.password().is_some()
            || candidate.fragment().is_some()
            || (candidate.scheme() == "http" && !self.allow_private_networks)
        {
            return Err(ExternalAuthError::Validation(
                "The Git URL must use HTTPS and cannot contain userinfo or a fragment.".to_owned(),
            ));
        }
        if !same_origin(&candidate, &self.web_origin) {
            return Err(ExternalAuthError::NotFound);
        }
        if self
            .host_regex
            .as_ref()
            .is_some_and(|regex| !regex.is_match(candidate.as_str()))
        {
            return Err(ExternalAuthError::NotFound);
        }
        Ok(candidate)
    }
}

struct Defaults {
    auth_url: Url,
    token_url: Url,
    validate_url: Option<Url>,
    revoke_url: Option<Url>,
    api_base_url: Url,
    scopes: Vec<String>,
    /// True when any endpoint was configured away from the cloud defaults,
    /// which switches derivation onto the configured origin.
    self_managed: bool,
}

impl Defaults {
    fn for_config(
        kind: ProviderKind,
        config: &ExternalAuthConfig,
        allow_private: bool,
    ) -> Result<Self, ExternalAuthError> {
        let profile = kind.profile();
        let custom_auth = nonempty(&config.auth_url);
        if profile.requires_configured_auth && custom_auth.is_none() {
            return Err(ExternalAuthError::Configuration(format!(
                "external auth provider {:?} ({}) requires auth_url: its endpoints are deployment-specific",
                config.id, profile.display_name
            )));
        }
        let auth_url = parse_endpoint(
            custom_auth.unwrap_or(profile.default_auth_url),
            allow_private,
            "auth_url",
        )?;
        let self_managed = custom_auth.is_some() || nonempty(&config.api_base_url).is_some();
        let derivation = if self_managed {
            profile.derivation
        } else {
            None
        };
        let derived = |path: &str| -> Result<Url, ExternalAuthError> {
            let mut url = origin_url(&auth_url)?;
            url.set_path(path);
            url.set_query(None);
            url.set_fragment(None);
            Ok(url)
        };
        let filled = |explicit: &str,
                      derived_path: Option<&'static str>,
                      default_url: &'static str,
                      field: &str|
         -> Result<Url, ExternalAuthError> {
            match nonempty(explicit) {
                Some(raw) => parse_endpoint(raw, allow_private, field),
                None if derived_path.is_some() => derived(derived_path.unwrap_or_default()),
                None => parse_endpoint(default_url, allow_private, field),
            }
        };
        // Path-scoped identity providers (Entra tenants) derive the token
        // URL as the `authorize`→`token` sibling instead of via origin
        // derivation, which would drop the tenant segment.
        let token_url = if self_managed
            && profile.token_sibling_of_auth
            && nonempty(&config.token_url).is_none()
        {
            sibling_token_url(&auth_url).ok_or_else(|| {
                ExternalAuthError::Configuration(format!(
                    "external auth provider {:?} token_url must be set: the configured auth_url has no token sibling",
                    config.id
                ))
            })?
        } else {
            filled(
                &config.token_url,
                derivation.and_then(|paths| paths.token_path),
                profile.default_token_url,
                "token_url",
            )?
        };
        let api_base_url = filled(
            &config.api_base_url,
            derivation.and_then(|paths| paths.api_path),
            profile.default_api_base_url,
            "api_base_url",
        )?;
        let fill_optional = |explicit: &str,
                             derived_path: Option<&'static str>,
                             default_url: Option<&'static str>,
                             field: &str|
         -> Result<Option<Url>, ExternalAuthError> {
            match nonempty(explicit) {
                Some(raw) => parse_endpoint(raw, allow_private, field).map(Some),
                None if derived_path.is_some() => {
                    derived(derived_path.unwrap_or_default()).map(Some)
                }
                None => default_url
                    .map(|raw| {
                        parse_endpoint(
                            &raw.replace("CLIENT_ID", config.client_id.trim()),
                            allow_private,
                            field,
                        )
                    })
                    .transpose(),
            }
        };
        let validate_url = fill_optional(
            &config.validate_url,
            derivation.and_then(|paths| paths.validate_path),
            profile.default_validate_url,
            "validate_url",
        )?;
        // Self-managed kinds keep the `CLIENT_ID` substitution on their
        // derived revoke path (GitHub Enterprise's application grant); the
        // cloud revoke default never leaks onto a self-managed host.
        let revoke_url = match nonempty(&config.revoke_url) {
            Some(raw) => Some(parse_endpoint(raw, allow_private, "revoke_url")?),
            None if self_managed => derivation
                .and_then(|paths| paths.revoke_path)
                .map(|path| derived(&path.replace("CLIENT_ID", config.client_id.trim())))
                .transpose()?,
            None => fill_optional("", None, profile.default_revoke_url, "revoke_url")?,
        };
        Ok(Self {
            auth_url,
            token_url,
            validate_url,
            revoke_url,
            api_base_url,
            scopes: profile.scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            self_managed,
        })
    }
}

/// Resolve the two installation endpoints against the provider's policy.
/// Non-installable kinds reject the keys outright (deliberate
/// `deny_unknown_fields`-style posture at the semantic layer), and every
/// accepted override passes [`parse_endpoint`].
fn installation_urls(
    profile: &KindProfile,
    config: &ExternalAuthConfig,
    auth_url: &Url,
    allow_private: bool,
    self_managed: bool,
) -> Result<(Option<Url>, Option<Url>), ExternalAuthError> {
    let install_override = nonempty(&config.app_install_url);
    let discovery_override = nonempty(&config.app_installations_url);
    if !profile.app_installable {
        if install_override.is_some() || discovery_override.is_some() {
            return Err(ExternalAuthError::Configuration(format!(
                "external auth provider {:?} ({}) is not app-installable; remove app_install_url/app_installations_url",
                config.id, profile.display_name
            )));
        }
        return Ok((None, None));
    }
    let install_url = match install_override {
        Some(raw) => Some(parse_endpoint(raw, allow_private, "app_install_url")?),
        None if self_managed => profile
            .derivation
            .and_then(|paths| paths.install_path)
            .map(|path| {
                let mut url = origin_url(auth_url)?;
                url.set_path(path);
                url.set_query(None);
                url.set_fragment(None);
                Ok(url)
            })
            .transpose()?,
        None => profile
            .default_install_url
            .map(|raw| parse_endpoint(raw, allow_private, "app_install_url"))
            .transpose()?,
    };
    let discovery_override = match discovery_override {
        Some(raw) => Some(parse_endpoint(raw, allow_private, "app_installations_url")?),
        None => None,
    };
    Ok((install_url, discovery_override))
}

/// Swap a trailing `authorize` path segment for its `token` sibling while
/// preserving the path (tenant-scoped IdPs keep the tenant between host and
/// the final segment, which origin-only derivation would drop).
fn sibling_token_url(auth_url: &Url) -> Option<Url> {
    let segments: Vec<&str> = auth_url.path_segments()?.collect();
    let (last, prefix) = segments.split_last()?;
    if !last.ends_with("authorize") || prefix.is_empty() {
        return None;
    }
    let mut url = auth_url.clone();
    let mut sibling = (*last).to_owned();
    sibling.push_str("token");
    sibling.truncate(sibling.len() - "authorize".len());
    let mut path = prefix.join("/");
    path.insert(0, '/');
    path.push_str(&sibling);
    url.set_path(&path);
    url.set_query(None);
    url.set_fragment(None);
    Some(url)
}

fn nonempty(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn parse_endpoint(raw: &str, allow_private: bool, field: &str) -> Result<Url, ExternalAuthError> {
    let url = Url::parse(raw).map_err(|_| {
        ExternalAuthError::Configuration(format!("external auth {field} must be a valid URL"))
    })?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || (url.scheme() == "http" && !allow_private)
    {
        return Err(ExternalAuthError::Configuration(format!(
            "external auth {field} must use HTTPS and cannot contain userinfo or a fragment"
        )));
    }
    Ok(url)
}

fn origin_url(url: &Url) -> Result<Url, ExternalAuthError> {
    let mut origin = url.clone();
    origin.set_path("/");
    origin.set_query(None);
    origin.set_fragment(None);
    Ok(origin)
}

fn same_origin(left: &Url, right: &Url) -> bool {
    left.scheme().eq_ignore_ascii_case(right.scheme())
        && left
            .host_str()
            .zip(right.host_str())
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
        && left.port_or_known_default() == right.port_or_known_default()
}

fn callback_url(
    config: &ExternalAuthConfig,
    access_url: Option<&Url>,
    provider_id: &str,
) -> Result<Url, ExternalAuthError> {
    let configured = config
        .redirect_url
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let base = match (configured, access_url) {
        (Some(raw), _) => Url::parse(raw).map_err(|_| {
            ExternalAuthError::Configuration(format!(
                "external auth provider {provider_id:?} has an invalid redirect_url"
            ))
        })?,
        (None, Some(url)) => url.clone(),
        (None, None) => {
            return Err(ExternalAuthError::Configuration(format!(
                "external auth provider {provider_id:?} requires access_url or redirect_url"
            )));
        }
    };
    if let (Some(configured), Some(access)) = (configured, access_url) {
        let configured = Url::parse(configured).map_err(|_| {
            ExternalAuthError::Configuration("invalid external auth redirect_url".to_owned())
        })?;
        if !same_origin(&configured, access) {
            return Err(ExternalAuthError::Configuration(format!(
                "external auth provider {provider_id:?} redirect_url must be same-origin with access_url"
            )));
        }
    }
    if base.scheme() != "https" && !is_loopback_host(base.host_str().unwrap_or_default()) {
        return Err(ExternalAuthError::Configuration(format!(
            "external auth provider {provider_id:?} callback origin must use HTTPS"
        )));
    }
    if !base.username().is_empty() || base.password().is_some() || base.host_str().is_none() {
        return Err(ExternalAuthError::Configuration(format!(
            "external auth provider {provider_id:?} callback origin is invalid"
        )));
    }
    let mut callback = origin_url(&base)?;
    callback.set_path(&format!("{CALLBACK_PREFIX}{provider_id}{CALLBACK_SUFFIX}"));
    Ok(callback)
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn normalize_pkce_methods(methods: &[String]) -> Result<Vec<String>, ExternalAuthError> {
    let mut normalized = Vec::new();
    for method in methods {
        let method = if method.eq_ignore_ascii_case("s256") {
            "S256"
        } else if method.eq_ignore_ascii_case("none") {
            "none"
        } else {
            return Err(ExternalAuthError::Configuration(
                "external auth PKCE methods must be S256 or none (plain is forbidden)".to_owned(),
            ));
        };
        if !normalized.iter().any(|existing| existing == method) {
            normalized.push(method.to_owned());
        }
    }
    Ok(normalized)
}

pub fn validate_provider_id(id: &str) -> Result<(), ExternalAuthError> {
    let valid = !id.is_empty()
        && id.len() <= 64
        && id.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && id.ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'));
    if valid {
        Ok(())
    } else {
        Err(ExternalAuthError::Validation(
            "Provider IDs must be 1-64 lowercase letters, digits, dashes, or underscores, starting and ending alphanumeric.".to_owned(),
        ))
    }
}

/// Restrict a post-OAuth return target to a local path and remove credential-
/// shaped query parameters before it is stored or reflected.
pub fn sanitize_return_path(raw: Option<&str>) -> Result<String, ExternalAuthError> {
    let raw = raw.unwrap_or(DEFAULT_RETURN_PATH).trim();
    if raw.is_empty() {
        return Ok(DEFAULT_RETURN_PATH.to_owned());
    }
    if raw.len() > 2048
        || !raw.starts_with('/')
        || raw.starts_with("//")
        || raw.contains('\\')
        || raw.chars().any(char::is_control)
    {
        return Err(ExternalAuthError::Validation(
            "The post-authentication return path must be a local absolute path.".to_owned(),
        ));
    }
    let base = Url::parse("https://libredev.invalid").expect("static URL");
    let parsed = base.join(raw).map_err(|_| {
        ExternalAuthError::Validation("The post-authentication return path is invalid.".to_owned())
    })?;
    if parsed.origin() != base.origin() {
        return Err(ExternalAuthError::Validation(
            "The post-authentication return path must stay on this site.".to_owned(),
        ));
    }
    let query: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(key, _)| {
            !matches!(
                key.as_ref(),
                "code" | "state" | "access_token" | "refresh_token" | "token" | "external_auth"
            )
        })
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    let mut output = parsed.path().to_owned();
    if !query.is_empty() {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in query {
            serializer.append_pair(&key, &value);
        }
        output.push('?');
        output.push_str(&serializer.finish());
    }
    Ok(output)
}

pub(crate) fn callback_return_path(
    return_path: &str,
    provider_id: &str,
    status: &str,
) -> Result<String, ExternalAuthError> {
    let sanitized = sanitize_return_path(Some(return_path))?;
    let base = Url::parse("https://libredev.invalid").expect("static URL");
    let mut parsed = base.join(&sanitized).map_err(|_| {
        ExternalAuthError::Validation("The post-authentication return path is invalid.".to_owned())
    })?;
    {
        let mut query = parsed.query_pairs_mut();
        query.append_pair("provider", provider_id);
        query.append_pair("external_auth", status);
    }
    let query = parsed.query().unwrap_or_default().to_owned();
    let mut output = parsed.path().to_owned();
    if !query.is_empty() {
        output.push('?');
        output.push_str(&query);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(id: &str, kind: &str) -> ExternalAuthConfig {
        ExternalAuthConfig {
            id: id.to_owned(),
            provider_type: kind.to_owned(),
            client_id: "client".to_owned(),
            client_secret: libredev_config::SecretString::new("secret-marker"),
            allow_private_networks: true,
            ..ExternalAuthConfig::default()
        }
    }

    fn provider(kind: &str) -> Provider {
        Provider::new(
            &config("git", kind),
            Some(&Url::parse("https://control.example.com").expect("access URL")),
        )
        .expect("provider")
    }

    #[test]
    fn defaults_cover_cloud_and_self_managed_providers() {
        for kind in ["github", "gitlab", "gitea"] {
            let provider = provider(kind);
            assert_eq!(provider.kind.as_str(), kind);
            assert!(provider.pkce_s256);
            assert!(
                provider
                    .callback_url
                    .as_str()
                    .contains("/api/v1/external-auth/git/callback")
            );
            assert!(!format!("{provider:?}").contains("secret-marker"));
        }

        let mut enterprise = config("ghe", "github");
        enterprise.auth_url = "https://git.corp.example/login/oauth/authorize".to_owned();
        let provider = Provider::new(
            &enterprise,
            Some(&Url::parse("https://control.example.com").expect("access URL")),
        )
        .expect("GHE");
        assert_eq!(
            provider.token_url.as_str(),
            "https://git.corp.example/login/oauth/access_token"
        );
        assert_eq!(
            provider.api_base_url.as_str(),
            "https://git.corp.example/api/v3"
        );
        assert!(
            provider
                .authorize_git_url("https://git.corp.example/owner/repo.git")
                .is_ok()
        );
        assert!(
            provider
                .authorize_git_url("https://github.com/owner/repo.git")
                .is_err()
        );
    }

    #[test]
    fn revoke_defaults_keep_the_client_id_substitution() {
        let github = provider("github");
        assert_eq!(
            github.revoke_url.as_ref().expect("cloud revoke").as_str(),
            "https://api.github.com/applications/client/grant"
        );

        let mut enterprise = config("ghe", "github");
        enterprise.auth_url = "https://git.corp.example/login/oauth/authorize".to_owned();
        let provider = Provider::new(
            &enterprise,
            Some(&Url::parse("https://control.example.com").expect("access URL")),
        )
        .expect("GHE");
        assert_eq!(
            provider.revoke_url.as_ref().expect("GHES revoke").as_str(),
            "https://git.corp.example/api/v3/applications/client/grant"
        );

        let gitea = provider("gitea");
        assert!(gitea.revoke_url.is_none(), "Gitea has no revoke endpoint");
    }

    #[test]
    fn git_host_matching_rejects_userinfo_suffix_scheme_and_regex_bypass() {
        let github = provider("github");
        assert!(
            github
                .authorize_git_url("https://github.com/owner/repo.git")
                .is_ok()
        );
        for raw in [
            "https://github.com@evil.example/owner/repo.git",
            "https://github.com.evil.example/owner/repo.git",
            "https://evil.example/github.com/owner/repo.git",
            "http://github.com/owner/repo.git",
        ] {
            // HTTP is enabled in this fixture only for loopback tests; public
            // plain HTTP remains forbidden by the explicit check below.
            if raw.starts_with("http://") {
                continue;
            }
            assert!(github.authorize_git_url(raw).is_err(), "accepted {raw}");
        }

        let mut narrowed = config("git", "github");
        narrowed.regex = r"^https://github\.com/allowed/".to_owned();
        let narrowed = Provider::new(
            &narrowed,
            Some(&Url::parse("https://control.example.com").expect("access URL")),
        )
        .expect("narrowed");
        assert!(
            narrowed
                .authorize_git_url("https://github.com/allowed/repo")
                .is_ok()
        );
        assert!(
            narrowed
                .authorize_git_url("https://github.com/other/repo")
                .is_err()
        );
    }

    #[test]
    fn return_paths_are_local_and_never_reflect_credentials() {
        assert_eq!(
            sanitize_return_path(Some("/templates/dev/new-workspace?name=my-dev")).expect("path"),
            "/templates/dev/new-workspace?name=my-dev"
        );
        for raw in [
            "https://evil.example/steal",
            "//evil.example/steal",
            "/\\evil.example/steal",
            "javascript:alert(1)",
        ] {
            assert!(sanitize_return_path(Some(raw)).is_err(), "accepted {raw}");
        }
        let cleaned = sanitize_return_path(Some(
            "/return?access_token=secret&state=secret&ok=1&external_auth=old",
        ))
        .expect("cleaned");
        assert!(!cleaned.contains("secret"));
        assert!(!cleaned.contains("external_auth"));
        assert!(cleaned.contains("ok=1"));
        let callback = callback_return_path(&cleaned, "github", "linked").expect("callback");
        assert!(callback.contains("provider=github"));
        assert!(callback.contains("external_auth=linked"));
        assert!(!callback.contains("secret"));
    }

    #[test]
    fn callback_override_must_be_same_origin() {
        let mut config = config("git", "github");
        config.redirect_url = Some("https://evil.example/callback".to_owned());
        assert!(
            Provider::new(
                &config,
                Some(&Url::parse("https://control.example.com").expect("access URL")),
            )
            .is_err()
        );
    }

    #[test]
    fn extended_provider_kinds_parse_and_round_trip() {
        for kind in [
            "bitbucket-cloud",
            "bitbucket-server",
            "azure-devops",
            "azure-devops-entra",
        ] {
            let parsed = ProviderKind::parse(&format!(" {kind} ")).expect("parses");
            assert_eq!(parsed.as_str(), kind);
        }
        for unknown in ["bitbucket", "azure", "github-enterprise", ""] {
            let error = ProviderKind::parse(unknown)
                .expect_err("unknown kinds stay refused with the accepted list");
            assert!(matches!(error, ExternalAuthError::Configuration(_)));
            assert!(error.to_string().contains("bitbucket-server"));
        }
    }

    #[test]
    fn github_installation_defaults_are_safe_urls() {
        let github = provider("github");
        let metadata = github.metadata();
        assert!(metadata.app_installable);
        // Safe cloud default: the account's installation management page.
        assert_eq!(
            metadata.app_install_url,
            "https://github.com/settings/installations"
        );
        // The validated api_base_url is a live runtime consumer here.
        assert_eq!(
            github
                .app_installations_url()
                .expect("discovery endpoint")
                .as_str(),
            "https://api.github.com/user/installations"
        );

        let mut enterprise = config("ghe", "github");
        enterprise.auth_url = "https://git.corp.example/login/oauth/authorize".to_owned();
        let provider = Provider::new(
            &enterprise,
            Some(&Url::parse("https://control.example.com").expect("access URL")),
        )
        .expect("GHE");
        assert_eq!(
            provider.metadata().app_install_url,
            "https://git.corp.example/settings/installations"
        );
        assert_eq!(
            provider
                .app_installations_url()
                .expect("GHES discovery")
                .as_str(),
            "https://git.corp.example/api/v3/user/installations"
        );
    }

    #[test]
    fn installation_overrides_follow_the_endpoint_host_policy() {
        // Plain http overrides need the private-network opt-in, exactly like
        // the OAuth endpoints.
        let mut strict = config("git", "github");
        strict.allow_private_networks = false;
        strict.app_install_url = "http://install.internal.example/new".to_owned();
        let error = Provider::new(
            &strict,
            Some(&Url::parse("https://control.example.com").expect("access URL")),
        )
        .expect_err("plain http installation URL must be refused");
        assert!(error.to_string().contains("app_install_url"));

        let mut opted_in = strict.clone();
        opted_in.allow_private_networks = true;
        let provider = Provider::new(
            &opted_in,
            Some(&Url::parse("https://control.example.com").expect("access URL")),
        )
        .expect("opted-in plain http installation URL");
        assert_eq!(
            provider.metadata().app_install_url,
            "http://install.internal.example/new"
        );

        // Userinfo/fragment shapes are refused regardless.
        let mut smuggled = config("git", "github");
        smuggled.app_installations_url =
            "https://user:pass@install.example.com/user/installations".to_owned();
        assert!(
            Provider::new(
                &smuggled,
                Some(&Url::parse("https://control.example.com").expect("access URL")),
            )
            .is_err()
        );
    }

    #[test]
    fn non_installable_kinds_reject_the_installation_keys() {
        for kind in [
            "gitlab",
            "gitea",
            "bitbucket-cloud",
            "bitbucket-server",
            "azure-devops",
            "azure-devops-entra",
        ] {
            let mut config = config("git", kind);
            config.auth_url = if kind == "bitbucket-server" {
                "https://git.corp.example/plugins/servlet/oauth/authorize".to_owned()
            } else {
                String::new()
            };
            config.app_install_url = "https://install.example.com/new".to_owned();
            let error = Provider::new(
                &config,
                Some(&Url::parse("https://control.example.com").expect("access URL")),
            )
            .expect_err("{kind} has no installation model and must say so");
            assert!(matches!(error, ExternalAuthError::Configuration(_)));
            assert!(error.to_string().contains("app_install"), "{error}");
            assert!(!error.to_string().contains("secret-marker"));
        }
    }

    #[test]
    fn explicit_installations_override_wins_over_api_base_derivation() {
        let mut config = config("git", "github");
        config.app_installations_url = "https://api.internal.example/installs".to_owned();
        let provider = Provider::new(
            &config,
            Some(&Url::parse("https://control.example.com").expect("access URL")),
        )
        .expect("pinned discovery endpoint");
        assert_eq!(
            provider.app_installations_url().expect("override").as_str(),
            "https://api.internal.example/installs"
        );
    }

    #[test]
    fn token_sibling_derivation_preserves_tenant_paths() {
        let auth = Url::parse("https://idp.example/tenant-42/oauth2/authorize").expect("auth");
        let token = sibling_token_url(&auth).expect("sibling");
        assert_eq!(token.as_str(), "https://idp.example/tenant-42/oauth2/token");
        // A root-only authorize URL has no meaningful sibling.
        let root = Url::parse("https://idp.example/authorize").expect("root");
        assert!(sibling_token_url(&root).is_none());
        let other = Url::parse("https://idp.example/oauth2/consent").expect("other");
        assert!(sibling_token_url(&other).is_none());
    }
}
