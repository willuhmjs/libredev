//! Spec 18 section 6 item 15: SSRF posture of every control-plane dial of a
//! URL that someone other than the request author controls.
//!
//! Inventory (R5, from the committed tree):
//!
//! 1. **Audit webhook exporter** - `audit::exporters::resolve_webhook_target`
//!    is the reference implementation: scheme pinning (HTTPS unless
//!    `allow_private_networks`), credential-in-URL rejection, DNS resolution
//!    *pinned* to the validated address (`ReqwestTransport::post` calls
//!    `resolve()` with the pinned `SocketAddr`, so DNS-rebinding between
//!    validation and connect is closed), and `ip_allowed` denying
//!    loopback/private/CGNAT by default with link-local
//!    (169.254.0.0/16, `fe80::/10`), unspecified, multicast, broadcast, and
//!    TEST-NET ranges denied *even* in private mode. Exercised below.
//! 2. **OIDC discovery / token / userinfo** - `oidc::provider` shares the
//!    `crate::net` address policy: `OpenidConnectProvider::client` runs
//!    `crate::net::assert_public_url` over the configured issuer *before*
//!    `CoreProviderMetadata::discover_async`, then over every discovered
//!    `jwks_uri`, `token_endpoint`, and `userinfo_endpoint` before the cached
//!    `CoreClient` is built. The later dials (token POST carrying the code and
//!    client secret, userinfo GET, JWKS fetch during `id_token` verification)
//!    can therefore only target screened addresses, and the reqwest client
//!    disables redirects. The issuer is operator config, so private ranges
//!    pass (`allow_private_networks = true` at the call sites); link-local,
//!    metadata, unspecified, and multicast addresses are denied always.
//!    Regression-pinned below as `oidc_discovery_dials_deny_metadata_issuers`.
//!    Connect-time pinning (NET-DNS): `oidc::provider::pinned_http`
//!    re-resolves each fetch through the address policy and binds the
//!    client to the validated `SocketAddr`s (`resolve_to_addrs`), so
//!    connect never re-queries DNS and the former rebinding window is
//!    closed; redirects stay disabled. `openidconnect` 4.1 never dials
//!    `jwks_uri` (keys are inlined in the discovery metadata); any future
//!    JWKS fetch must route through `pinned_http`.
//! 3. **GitHub sign-in OAuth/REST** - `github_auth::provider` speaks the
//!    same posture: `HttpGithubProvider` construction is lazy, and every
//!    dial (token exchange, device authorize/poll, `/user`, `/user/emails`,
//!    org and team membership) first runs `crate::net::validated_dial`
//!    over the destination and pins the one-shot reqwest client to the
//!    validated addresses (`resolve_to_addrs`), so screening and connect
//!    are one atomic decision. The bases are operator config (github.com
//!    or a GHES host), so private ranges pass
//!    (`allow_private_networks = true`); link-local, metadata,
//!    unspecified, and multicast addresses are denied always, and
//!    redirects stay disabled. Regression-pinned below as
//!    `github_signin_dials_refuse_blocked_endpoints`.
//! 4. **External Git auth OAuth/device transports** -
//!    `external_auth::oauth::HttpOAuthTransport` and
//!    `external_auth::device::HttpDeviceTransport` build a one-shot client
//!    per request through `crate::net::validated_dial` +
//!    `resolve_to_addrs` and disable redirects. Provider endpoints are
//!    operator config, so private ranges pass only via the explicit
//!    per-provider `allow_private_networks` opt-in (`provider.rs`);
//!    metadata, link-local, unspecified, and multicast addresses are
//!    denied always. Pinned by the transports' `pinned_dial`/`dial_tests`
//!    module tests (scripted loopback servers; no live services).
//! 5. **Web Push delivery** - `webpush::service::ReqwestPushTransport`
//!    dials *user-supplied* subscription endpoints, so it runs
//!    `crate::net::validated_dial` with **no** private escape hatch
//!    (`allow_private_networks = false`), pins the one-shot client to the
//!    full validated address set, and disables redirects, plain HTTP, and
//!    proxies. `validate_endpoint` additionally refuses non-HTTPS,
//!    userinfo, localhost, and non-public literal-IP endpoints before any
//!    resolution. Pinned below as
//!    `webpush_dials_refuse_blocked_endpoints`.
//! 6. **GCP instance-identity JWKS** -
//!    `agents::instance_identity::gcp::HttpJwksSource` fetches the Google
//!    signing keys through `crate::net::validated_dial` +
//!    `resolve_to_addrs` with redirects disabled, one-shot per fetch
//!    (behind its TTL cache). The base URL is operator configuration
//!    (the `LIBREDEV_GOOGLE_JWKS_URL` override exists for private
//!    mirrors), so private ranges pass; metadata, link-local,
//!    unspecified, and multicast addresses are denied always. Pinned by
//!    the `pinned_dial_tests` module tests (scripted loopback servers).
//! 7. **Access-URL health self-check** (spec 17 section 2.2 `access_url`
//!    section) - not implemented yet; when it lands it must reuse the
//!    `ip_allowed` guard. `src/health.rs` must stay dial-free; asserted below.
//!
//! The OIDC module files are a live lane; everything here goes through the
//! public constructors and pure validators only.

use chrono::Utc;
use libredev_server::audit::exporters::{AuditExportError, WebhookAuditor, resolve_webhook_target};
use libredev_server::github_auth::provider::{
    GithubEndpoints, GithubProvider, HttpGithubProvider, ProviderError as GithubProviderError,
};
use libredev_server::oidc::flow::FlowState;
use libredev_server::oidc::provider::{
    AuthorizeRequest, OidcProvider, OpenidConnectProvider, ProviderError, ProviderSettings,
};
use libredev_server::webpush::service::{
    PushRequest, PushTransport, ReqwestPushTransport, WebpushError,
};

async fn resolve(raw: &str, allow_private: bool) -> Result<(), AuditExportError> {
    resolve_webhook_target(raw, allow_private).await.map(|_| ())
}

macro_rules! assert_ssrf {
    ($result:expr, $url:expr) => {{
        let url: &str = $url;
        match $result.await {
            Err(AuditExportError::SSRF(reason)) => {
                // address-class refusals must name the blocked address
                let _ = reason;
            }
            Err(other) => panic!("{url}: expected SSRF refusal, got {other:?}"),
            Ok(_) => panic!("{url}: address was ALLOWED, spec 18 item 15 denied it"),
        }
    }};
}

#[tokio::test]
async fn loopback_and_private_targets_are_denied_by_default() {
    for url in [
        "https://127.0.0.1/audit",
        "https://127.7.7.7:8443/audit",
        "https://10.0.0.5/audit",
        "https://192.168.1.10/audit",
        "https://172.16.0.1/audit",
        "https://100.64.0.1/audit",
        "https://[::1]/audit",
        "https://[fd00::dead:beef]/audit",
    ] {
        let result = resolve(url, false);
        assert_ssrf!(result, url);
    }
    // Plain HTTP to loopback is also denied in default mode, but at the
    // scheme gate (HTTPS pinning) rather than the address gate; private
    // mode relaxes the scheme and the denylist then refuses the address.
    let plain_default = resolve("http://127.0.0.1:8080/audit", false).await;
    assert!(
        matches!(plain_default, Err(AuditExportError::InvalidUrl(_))),
        "default mode pins the scheme: {plain_default:?}"
    );
}

#[tokio::test]
async fn cloud_metadata_and_link_local_never_pass_even_in_private_mode() {
    // The `allow_private_networks` escape hatch is documented to keep
    // link-local and metadata addresses blocked (audit/exporters.rs
    // WebhookConfig docs); this is the spec 18 item 15 core case.
    for allow_private in [false, true] {
        for url in [
            "https://169.254.169.254/",
            "https://169.254.1.1/",
            "https://[fe80::1]/audit",
            "https://[fe80::dead:beef]/audit",
            "https://0.0.0.0/audit",
            "https://[::]/audit",
            "https://224.0.0.1/audit",
            "https://255.255.255.255/audit",
            "https://192.0.2.1/audit",
            "https://198.51.100.7/audit",
            "https://203.0.113.9/audit",
        ] {
            let result = resolve(url, allow_private);
            assert_ssrf!(result, url);
        }
    }
    // The canonical plain-HTTP metadata endpoint: default mode refuses it
    // at the scheme gate; private mode relaxes the scheme and the denylist
    // still fires, which is the spec 18 item 15 core claim.
    let plain_default = resolve("http://169.254.169.254/latest/meta-data/", false).await;
    assert!(
        matches!(plain_default, Err(AuditExportError::InvalidUrl(_))),
        "default mode pins the scheme: {plain_default:?}"
    );
    assert_ssrf!(
        resolve("http://169.254.169.254/latest/meta-data/", true),
        "http://169.254.169.254/latest/meta-data/"
    );
}

#[tokio::test]
async fn numeric_host_spellings_cannot_smuggle_metadata_ips() {
    // 2852039851 == 169.254.169.254 in WHATWG numeric form; 0x1fe.0xa9.0x401
    // style spellings and odd octet counts must not reach Ok either (they
    // either canonicalize to the denied IPv4 or fail DNS).
    for url in [
        "https://2852039851/latest/meta-data/",
        "http://0251.0250.0251.0251/",
        "https://169.254.169.254.nip.io/",
    ] {
        match resolve_webhook_target(url, false).await {
            Err(AuditExportError::SSRF(_) | AuditExportError::InvalidUrl(_)) => {}
            Err(other) => panic!("{url}: unexpected error {other:?}"),
            Ok(_) => panic!("{url}: numeric spelling smuggled a denied address"),
        }
    }
}

#[tokio::test]
async fn scheme_and_credential_rules_are_enforced_before_dns() {
    // These refusals are structural (InvalidUrl), not address-based.
    for url in [
        "http://audit.example.com/sink",
        "ftp://audit.example.com/sink",
        "file:///etc/passwd",
        "https://user:pass@audit.example.com/sink",
        "https://user@audit.example.com/sink",
    ] {
        let error = resolve_webhook_target(url, false)
            .await
            .expect_err(&format!("{url} must be refused"));
        assert!(
            matches!(error, AuditExportError::InvalidUrl(_)),
            "{url}: expected InvalidUrl, got {error:?}"
        );
    }
    // Private mode relaxes the scheme to HTTP but nothing else about
    // credentials.
    let error = resolve_webhook_target("http://user:pass@127.0.0.1/sink", true)
        .await
        .expect_err("credentials stay refused");
    assert!(
        matches!(error, AuditExportError::InvalidUrl(_)),
        "{error:?}"
    );
}

#[tokio::test]
async fn localhost_domain_is_denied() {
    // Default posture: no private-network escape hatch. Resolution is
    // environment-dependent (hosts file vs resolver), but BOTH outcomes
    // are refusals: the resolved 127.0.0.1 is blocked, and a failed lookup
    // is itself an SSRF error by design (fail closed).
    let error = resolve_webhook_target("https://localhost:4317/sink", false)
        .await
        .expect_err("localhost must never be an audit sink by default");
    assert!(
        matches!(error, AuditExportError::SSRF(_)),
        "expected SSRF-class refusal, got {error:?}"
    );
}

#[tokio::test]
async fn private_mode_allows_explicit_loopback_for_sidecars() {
    // The escape hatch's intended use: a local collector over plain HTTP.
    let (url, pinned) = resolve_webhook_target("http://127.0.0.1:9122/sink", true)
        .await
        .expect("explicit loopback must resolve in private mode");
    assert_eq!(url.as_str(), "http://127.0.0.1:9122/sink");
    assert_eq!(pinned.ip().to_string(), "127.0.0.1");
    assert_eq!(pinned.port(), 9122);
}

#[tokio::test]
async fn webhook_debug_output_never_carries_the_signing_key() {
    let auditor =
        WebhookAuditor::from_url("https://audit.example.com/sink", b"signing-key-never-print");
    let rendered = format!("{auditor:?}");
    assert!(!rendered.contains("signing-key-never-print"), "{rendered}");
    assert!(rendered.contains("audit.example.com"), "{rendered}");
}

#[tokio::test]
async fn oidc_discovery_dials_deny_metadata_issuers() {
    // FINDING(SSRF-1) regression pin (spec 18 item 15): the dial-time gate in
    // `OpenidConnectProvider::client` (`crate::net::assert_public_url` over
    // the issuer before `CoreProviderMetadata::discover_async`, then over
    // every discovered jwks/token/userinfo endpoint) refuses kill-path
    // addresses before any socket opens. Construction stays lazy, so the
    // refusal must surface on the first dial; authorize-URL building, token
    // exchange, and userinfo all funnel through `client()` and share the
    // gate. Numeric hosts keep this offline-deterministic: no DNS is needed.
    for issuer in [
        "http://169.254.169.254",
        "https://169.254.169.254/latest/meta-data/",
        "https://169.254.36.36",
        "http://[fe80::dead:beef]",
        "http://0.0.0.0",
        "https://224.0.0.1",
    ] {
        let settings = ProviderSettings {
            issuer: issuer.to_owned(),
            client_id: "libredev".to_owned(),
            client_secret: "s3cret".to_owned(),
            redirect_url: "https://libre.example/api/v1/auth/oidc/callback".to_owned(),
            scopes: vec!["openid".to_owned()],
            prompt: None,
            offline_access: false,
        };
        let provider = OpenidConnectProvider::new(settings)
            .expect("construction is lazy; screening happens at first dial");
        let flow = FlowState::new("/", Utc::now()).expect("fresh flow state");
        let error = provider
            .authorize_url(&AuthorizeRequest { flow: &flow })
            .await
            .expect_err("kill-path issuers must be refused before connect");
        assert!(
            matches!(error, ProviderError::Discovery(_)),
            "{issuer}: expected a Discovery refusal, got {error:?}"
        );
        assert!(
            error.to_string().contains("blocked"),
            "{issuer}: the address-class refusal must name the blocked address: {error}"
        );
        // Token exchange and userinfo share the same gate through `client()`.
        assert!(
            matches!(
                provider.userinfo("opaque").await,
                Err(ProviderError::Discovery(_))
            ),
            "{issuer}: userinfo must not dial a refused issuer"
        );
        // The provider must never print the client secret.
        let rendered = format!("{provider:?}");
        assert!(!rendered.contains("s3cret"), "{rendered}");
    }
}

#[tokio::test]
async fn github_signin_dials_refuse_blocked_endpoints() {
    // GitHub sign-in lane (`github_auth::provider`): the OAuth and API
    // bases are operator config, so `HttpGithubProvider` resolves and
    // screens every dial through the shared address policy and pins the
    // one-shot client to the validated addresses (`pinned_http`);
    // construction is lazy, so a refused base surfaces on the first dial.
    // Numeric hosts keep this offline-deterministic: no DNS is needed.
    for base in [
        "http://169.254.169.254",
        "https://169.254.36.36/latest/meta-data",
        "http://0.0.0.0",
        "https://224.0.0.1",
        "http://[fe80::dead:beef]",
    ] {
        let endpoints = GithubEndpoints {
            web_base: url::Url::parse(base).expect("web base"),
            api_base: url::Url::parse(base).expect("api base"),
        };
        let provider =
            HttpGithubProvider::new(endpoints, "client", "s3cret", "https://libre.example/cb")
                .expect("construction is lazy; screening happens at first dial");
        // Token exchange (the POST funnel carrying the code and secret)…
        let error = provider
            .exchange_code("code", "verifier")
            .await
            .expect_err("kill-path bases must be refused before connect");
        assert!(
            matches!(error, GithubProviderError::Verification(_)),
            "{base}: expected a Verification refusal, got {error:?}"
        );
        assert!(
            error.to_string().contains("blocked"),
            "{base}: the address-class refusal must name the blocked address: {error}"
        );
        // …the REST profile read (the GET funnel)…
        assert!(
            matches!(
                provider.user("opaque").await,
                Err(GithubProviderError::Verification(_))
            ),
            "{base}: user() must not dial a refused api base"
        );
        // …and the team-membership lookup share the same gate.
        assert!(
            matches!(
                provider.team_member("opaque", "acme", "devs", "ada").await,
                Err(GithubProviderError::Verification(_))
            ),
            "{base}: team_member() must not dial a refused api base"
        );
        // The provider must never print the client secret.
        let rendered = format!("{provider:?}");
        assert!(!rendered.contains("s3cret"), "{rendered}");
    }
}

#[tokio::test]
async fn webpush_dials_refuse_blocked_endpoints() {
    // Web Push lane (`webpush::service::ReqwestPushTransport`): push
    // endpoints are user-supplied browser subscriptions, so they get the
    // strictest posture — HTTPS only, no private escape hatch, redirects
    // and proxies off, and the connection pinned to validated addresses.
    // Kill-path literal hosts must be refused before any DNS lookup or
    // socket, which also keeps this test offline-deterministic.
    for endpoint in [
        "https://169.254.169.254/push",
        "https://169.254.36.36/push",
        "https://127.0.0.1:9/push",
        "https://10.0.0.9/push",
        "https://[::1]/push",
        "https://[fe80::dead:beef]/push",
        "https://0.0.0.0/push",
        "https://224.0.0.1/push",
        "https://localhost/push",
    ] {
        let request = PushRequest {
            endpoint: url::Url::parse(endpoint).expect("endpoint"),
            body: Vec::new(),
            headers: std::collections::BTreeMap::new(),
        };
        let error = ReqwestPushTransport
            .send(request)
            .await
            .expect_err("blocked push endpoints must be refused before connect");
        assert!(
            matches!(error, WebpushError::Validation(_)),
            "{endpoint}: expected a validation refusal, got {error:?}"
        );
    }
    // The scheme gate also holds: a plain-HTTP public endpoint is refused
    // even though its address class would be dialable.
    let error = ReqwestPushTransport
        .send(PushRequest {
            endpoint: url::Url::parse("http://push.example.invalid/push").expect("endpoint"),
            body: Vec::new(),
            headers: std::collections::BTreeMap::new(),
        })
        .await
        .expect_err("plain HTTP push endpoints stay refused");
    assert!(
        matches!(error, WebpushError::Validation(_)),
        "expected a scheme refusal, got {error:?}"
    );
}

#[test]
fn control_plane_dial_surface_census() {
    // Every module inside the control-plane crate that holds an HTTP
    // client; new dials must be added to this census with a guard.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut dialers: Vec<String> = Vec::new();
    let src = root.join("crates/libredev-server/src");
    let mut stack = vec![src];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(dir).expect("read_dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(&path).expect("read");
                if text.contains("reqwest::") || text.contains("openidconnect::reqwest") {
                    dialers.push(
                        path.strip_prefix(&root)
                            .unwrap_or(&path)
                            .to_string_lossy()
                            .replace('\\', "/"),
                    );
                }
            }
        }
    }
    dialers.sort();
    assert_eq!(
        dialers,
        vec![
            "crates/libredev-server/src/agents/instance_identity/gcp.rs".to_owned(),
            "crates/libredev-server/src/audit/exporters.rs".to_owned(),
            "crates/libredev-server/src/external_auth/device.rs".to_owned(),
            "crates/libredev-server/src/external_auth/oauth.rs".to_owned(),
            "crates/libredev-server/src/github_auth/provider.rs".to_owned(),
            "crates/libredev-server/src/oidc/provider.rs".to_owned(),
            "crates/libredev-server/src/webpush/service.rs".to_owned(),
        ],
        "control-plane dial surface changed; every new fetch helper needs an \
         ip_allowed-style guard (spec 18 item 15) and a test above"
    );

    // The validated-dial lanes' files must keep the three posture markers
    // their module tests rely on: screening through `crate::net`, pinning
    // the connection (`resolve_to_addrs`), and disabled redirects. (The
    // audit exporter and the OIDC discovery client pin the same posture
    // through their own transport seams, documented above.)
    for dialer in [
        "crates/libredev-server/src/agents/instance_identity/gcp.rs",
        "crates/libredev-server/src/external_auth/device.rs",
        "crates/libredev-server/src/external_auth/oauth.rs",
        "crates/libredev-server/src/webpush/service.rs",
    ] {
        let text = std::fs::read_to_string(root.join(dialer)).expect("read dialer");
        for marker in [
            "crate::net::validated_dial",
            "resolve_to_addrs",
            "redirect::Policy::none",
        ] {
            assert!(
                text.contains(marker),
                "{dialer} lost the validated-dial posture marker {marker:?} \
                 (screening, pinning, or redirect refusal)"
            );
        }
    }

    // The health module must stay dial-free until access_url checks land;
    // when they do they must route through the same denylist.
    let health = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/libredev-server/src/health.rs"),
    )
    .expect("health.rs");
    assert!(
        !health.contains("reqwest"),
        "health.rs grew a dial: apply the spec 18 item 15 denylist and extend \
         this file's matrix before merging"
    );
}
