//! Outer HTTP canonicalization for the control-plane listener.
//!
//! The redirect target is always derived from `access_url`; request Host and
//! forwarding headers are used only to decide whether a redirect is needed.
//! Consequently a hostile Host or X-Forwarded-Host value can never become a
//! Location header. Forwarded scheme/host values are consulted only when the
//! direct TCP peer is in `trusted_proxies`, and transport security is otherwise
//! proved by the server-only `HttpsRequest` extension.
//!
//! Health probes, mesh/relay traffic, valid wildcard workspace app hosts,
//! path-form apps, and WebSocket upgrades deliberately bypass canonicalization.
//! In particular, a 307 to a WebSocket handshake would discard the upgrade
//! headers and turn a realtime connection into an ordinary HTTP response.

use std::net::{IpAddr, SocketAddr};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, Version, header},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
};
use url::Url;

use super::{
    proxy_trust::ProxyTrust,
    security_headers::HttpsRequest,
};

/// Marker installed by the redirect-only plain-HTTP listener.
///
/// It is a server extension, not a request header, so clients cannot opt into
/// redirect-only behavior by sending a header of their own.
#[derive(Clone, Copy, Debug, Default)]
pub struct RedirectOnly;

/// Validated, immutable inputs for the outer canonicalization middleware.
#[derive(Clone, Debug)]
pub struct CanonicalPolicy {
    access_url: Option<Url>,
    redirect_to_access_url: bool,
    redirect_http_to_https: bool,
    wildcard_domain: Option<String>,
    path_apps: bool,
    proxy_trust: ProxyTrust,
}

impl CanonicalPolicy {
    /// Project the deployment's canonicalization settings once at router
    /// assembly. No request-controlled value is retained in the policy.
    #[must_use]
    pub fn from_config(config: &libredev_config::Deployment) -> Self {
        // The two switches intentionally form one canonicalization lane. In
        // particular, enabling only TLS's HTTP->HTTPS switch must not leave a
        // second, uncanonical host surface running beside the TLS listener.
        let tls_redirect = config
            .tls
            .as_ref()
            .is_some_and(|tls| tls.redirect_http_to_https);
        let wildcard_domain = config.wildcard_domain.clone().or_else(|| {
            config
                .wildcard_access_url
                .as_ref()
                .and_then(Url::host_str)
                .map(|host| host.trim_start_matches("*.").to_owned())
        });
        Self {
            access_url: config.access_url.clone(),
            redirect_to_access_url: config.redirect_to_access_url,
            redirect_http_to_https: tls_redirect,
            wildcard_domain,
            path_apps: config.path_apps,
            proxy_trust: ProxyTrust::from_config(config),
        }
    }

    /// The configured canonical URL, if one exists.
    #[must_use]
    pub fn access_url(&self) -> Option<&Url> {
        self.access_url.as_ref()
    }
}

/// Outermost request middleware. Register after the application proxy guard so
/// app host classification happens before the dashboard's routing chain, while
/// canonicalization still gets the first opportunity to redirect non-app traffic.
pub async fn canonicalize(
    State(policy): State<CanonicalPolicy>,
    request: Request,
    next: Next,
) -> Response {
    let redirect_only = request.extensions().get::<RedirectOnly>().is_some();

    // These exceptions are intentionally before the redirect-only check too:
    // the plain listener is not allowed to break probe or mesh/relay clients.
    if is_exception(&policy, &request) {
        return next.run(request).await;
    }

    let Some(access_url) = policy.access_url.as_ref() else {
        if redirect_only {
            // A redirect-only socket must never fall through to the application
            // when no canonical destination exists.
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        return next.run(request).await;
    };

    if !redirect_only && !policy.redirect_to_access_url && !policy.redirect_http_to_https {
        return next.run(request).await;
    }

    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(address)| address.ip());
    let trusted = peer.is_some_and(|ip| policy.proxy_trust.is_trusted(ip));
    let effective_host = request_host(request.headers(), trusted);
    let transport_https = request.extensions().get::<HttpsRequest>().is_some();
    let effective_scheme = request_scheme(request.headers(), transport_https, trusted);

    let host_canonical = effective_host
        .as_deref()
        .is_some_and(|host| authority_matches(host, access_url));
    let scheme_canonical = effective_scheme == access_url.scheme();

    // Full access-URL canonicalization checks both parts. The TLS switch is a
    // narrower upgrade rule: for an HTTPS access URL it also closes the
    // non-canonical-host gap, but it must never redirect an HTTPS deployment
    // whose canonical URL is deliberately plain HTTP.
    let canonical_https = access_url.scheme() == "https";
    let check_host = policy.redirect_to_access_url
        || (policy.redirect_http_to_https && canonical_https);
    let check_scheme = policy.redirect_to_access_url
        || (policy.redirect_http_to_https && canonical_https && !scheme_canonical);
    let should_redirect = redirect_only
        || (check_host && !host_canonical)
        || (check_scheme && !scheme_canonical);
    if should_redirect {
        return redirect_to(access_url, request.uri());
    }
    next.run(request).await
}

fn redirect_to(access_url: &Url, request_uri: &Uri) -> Response {
    let mut target = access_url.clone();
    // Access URLs are public origins. Do not accidentally reproduce credentials
    // or a configured query/fragment in a redirect, even for hand-built configs.
    let _ = target.set_username("");
    let _ = target.set_password(None);
    target.set_query(None);
    target.set_fragment(None);

    let request_path = request_uri.path();
    let base_path = target.path().trim_end_matches('/');
    let path = if base_path.is_empty()
        || request_path == base_path
        || request_path.starts_with(&format!("{base_path}/"))
    {
        request_path.to_owned()
    } else {
        format!("{base_path}{request_path}")
    };
    target.set_path(if path.is_empty() { "/" } else { &path });
    target.set_query(request_uri.query());

    let location = target.to_string();
    let mut response = Redirect::temporary(&location).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    response
}

fn is_exception(policy: &CanonicalPolicy, request: &Request) -> bool {
    let path = request.uri().path();
    if matches!(path, "/healthz" | "/readyz" | "/api/v1/health") {
        return true;
    }
    if is_websocket(request) {
        return true;
    }

    let mesh_or_relay = is_mesh_or_relay_path(path);
    if mesh_or_relay {
        // DERP-style direct dials and inter-replica relay requests must reach
        // the replica that owns the socket. Keeping the exception on these
        // protocol paths prevents a relay header from bypassing host checks on
        // an arbitrary dashboard route.
        return true;
    }

    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(address)| address.ip());
    let trusted = peer.is_some_and(|ip| policy.proxy_trust.is_trusted(ip));
    let host = request_host(request.headers(), trusted);
    if host.as_deref().is_some_and(|host| is_wildcard_app(policy, host)) {
        return true;
    }

    policy.path_apps
        && (path.starts_with("/@") || path.to_ascii_lowercase().starts_with("/%40"))
}

fn is_mesh_or_relay_path(path: &str) -> bool {
    path == "/derp"
        || path.starts_with("/derp/")
        || path == "/api/v1/mesh"
        || path.starts_with("/api/v1/mesh/")
        || path == "/api/v1/relay"
        || path.starts_with("/api/v1/relay/")
}

pub(crate) fn is_websocket(request: &Request) -> bool {
    let headers = request.headers();
    let extended_connect = request.version() == Version::HTTP_2
        && request.method() == Method::CONNECT;
    let connection_upgrade = header_has_token(headers, header::CONNECTION, "upgrade");
    let websocket_upgrade = header_has_token(headers, header::UPGRADE, "websocket");
    (connection_upgrade || extended_connect)
        && (websocket_upgrade || extended_connect)
        && headers.contains_key("sec-websocket-key")
        && headers
            .get("sec-websocket-version")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|version| version.trim() == "13")
}

fn header_has_token(headers: &HeaderMap, name: header::HeaderName, token: &str) -> bool {
    headers.get_all(name).iter().any(|value| {
        value
            .to_str()
            .is_ok_and(|value| value.split(',').any(|part| part.trim().eq_ignore_ascii_case(token)))
    })
}

fn is_wildcard_app(policy: &CanonicalPolicy, raw_host: &str) -> bool {
    let Some(zone) = policy.wildcard_domain.as_deref() else {
        return false;
    };
    let zone = zone
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if zone.is_empty() {
        return false;
    }
    let Some(authority) = parse_authority(raw_host, "http") else {
        return false;
    };
    let host = normalize_host(authority.host);
    if host == zone || !host.ends_with(&format!(".{zone}")) {
        return false;
    }
    // Do not let an arbitrary subdomain of the wildcard zone bypass the
    // canonical host check. The app grammar is the existing routing contract.
    crate::apps::parse_app_host(&host).is_some()
}

#[derive(Debug)]
struct Authority {
    host: String,
    port: u16,
}

fn request_host(headers: &HeaderMap, trusted: bool) -> Option<String> {
    let mut host_values = headers.get_all(header::HOST).iter();
    let direct = match (host_values.next(), host_values.next()) {
        (Some(value), None) => value.to_str().ok().map(str::to_owned),
        _ => None,
    };
    if !trusted {
        return direct;
    }

    // A trusted proxy may supply the public authority. Invalid or ambiguous
    // values fail closed to a canonical redirect rather than falling back to a
    // client-controlled Host header.
    match forwarded_host(headers) {
        ForwardedHost::Missing => direct,
        ForwardedHost::Valid(host) => Some(host),
        ForwardedHost::Invalid => None,
    }
}

enum ForwardedHost {
    Missing,
    Valid(String),
    Invalid,
}

fn forwarded_host(headers: &HeaderMap) -> ForwardedHost {
    let x_forwarded: Vec<Option<&str>> = headers
        .get_all("x-forwarded-host")
        .iter()
        .map(|value| value.to_str().ok())
        .collect();
    if !x_forwarded.is_empty() {
        if x_forwarded.len() != 1 {
            return ForwardedHost::Invalid;
        }
        let Some(value) = x_forwarded[0] else {
            return ForwardedHost::Invalid;
        };
        if value.contains(',') {
            return ForwardedHost::Invalid;
        }
        return match parse_authority(value, "http") {
            Some(_) => ForwardedHost::Valid(value.to_owned()),
            None => ForwardedHost::Invalid,
        };
    }

    let forwarded: Vec<Option<&str>> = headers
        .get_all(header::FORWARDED)
        .iter()
        .map(|value| value.to_str().ok())
        .collect();
    if forwarded.is_empty() {
        return ForwardedHost::Missing;
    }
    if forwarded.iter().any(Option::is_none) {
        return ForwardedHost::Invalid;
    }
    let forwarded: Vec<&str> = forwarded.into_iter().flatten().collect();
    let mut hosts = Vec::new();
    for element in forwarded.iter().flat_map(|value| value.split(',')) {
        for parameter in element.split(';') {
            let parameter = parameter.trim();
            if let Some((name, value)) = parameter.split_once('=')
                && name.trim().eq_ignore_ascii_case("host")
            {
                let value = value.trim().trim_matches('"');
                if parse_authority(value, "http").is_none() {
                    return ForwardedHost::Invalid;
                }
                hosts.push(value.to_owned());
            }
        }
    }
    match hosts.as_slice() {
        [] => ForwardedHost::Missing,
        [host] => ForwardedHost::Valid((*host).clone()),
        _ => ForwardedHost::Invalid,
    }
}

fn request_scheme(headers: &HeaderMap, transport_https: bool, trusted: bool) -> String {
    if trusted {
        let mut forwarded_proto = headers.get_all("x-forwarded-proto").iter();
        if let Some(value) = forwarded_proto.next() {
            if forwarded_proto.next().is_some() {
                return "invalid".to_owned();
            }
            return value
                .to_str()
                .ok()
                .map(str::trim)
                .filter(|value| !value.contains(','))
                .map(str::to_ascii_lowercase)
                .filter(|value| matches!(value.as_str(), "http" | "https"))
                .unwrap_or_else(|| "invalid".to_owned());
        }
        let mut protocols = Vec::new();
        for value in headers.get_all(header::FORWARDED).iter() {
            let Ok(value) = value.to_str() else {
                return "invalid".to_owned();
            };
            for element in value.split(',') {
                for parameter in element.split(';') {
                    let parameter = parameter.trim();
                    if let Some((name, proto)) = parameter.split_once('=')
                        && name.trim().eq_ignore_ascii_case("proto")
                    {
                        protocols.push(proto.trim().trim_matches('"').to_ascii_lowercase());
                    }
                }
            }
        }
        if let [protocol] = protocols.as_slice()
            && matches!(protocol.as_str(), "http" | "https")
        {
            return (*protocol).clone();
        }
        if !protocols.is_empty() {
            return "invalid".to_owned();
        }
    }
    if transport_https { "https" } else { "http" }.to_owned()
}

fn authority_matches(raw_host: &str, access_url: &Url) -> bool {
    let Some(request) = parse_authority(raw_host, access_url.scheme()) else {
        return false;
    };
    let Some(canonical_host) = access_url.host_str() else {
        return false;
    };
    let Some(canonical_port) = access_url.port_or_known_default() else {
        return false;
    };
    normalize_host(request.host) == normalize_host(canonical_host.to_owned())
        && request.port == canonical_port
}

fn parse_authority(raw: &str, scheme: &str) -> Option<Authority> {
    if raw.is_empty()
        || raw
            .chars()
            .any(|character| matches!(character, '/' | '\\' | '@' | '?' | '#' | ',' | '%'))
        || raw.chars().any(char::is_whitespace)
        || raw.contains("://")
    {
        return None;
    }
    let parsed = Url::parse(&format!("{scheme}://{raw}")).ok()?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    Some(Authority {
        host: parsed.host_str()?.to_owned(),
        port: parsed.port_or_known_default()?,
    })
}

fn normalize_host(host: String) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        body::Body,
        http::{Request as HttpRequest, header},
        routing::get,
    };
    use std::net::SocketAddr;
    use tower::ServiceExt;

    fn config(access_url: &str) -> libredev_config::Deployment {
        let mut config = libredev_config::Deployment::default();
        config.access_url = Some(Url::parse(access_url).expect("access URL"));
        config.redirect_to_access_url = true;
        config
    }

    fn app(config: libredev_config::Deployment) -> Router {
        let policy = CanonicalPolicy::from_config(&config);
        Router::new()
            .route("/", get(|| async { "ok" }))
            .route("/healthz", get(|| async { "ok" }))
            .route("/readyz", get(|| async { "ok" }))
            .route("/api/v1/health", get(|| async { "ok" }))
            .route("/api/v1/mesh/coordinate", get(|| async { "ok" }))
            .route("/api/v1/relay/ws", get(|| async { "ok" }))
            .route("/api/v1/files", get(|| async { "ok" }))
            .fallback(|| async { "fallback" })
            .layer(axum::middleware::from_fn_with_state(policy, canonicalize))
    }

    fn request(host: &str) -> HttpRequest<Body> {
        HttpRequest::builder()
            .uri("/")
            .header(header::HOST, host)
            .body(Body::empty())
            .expect("request")
    }

    async fn response(
        app: Router,
        request: HttpRequest<Body>,
        peer: SocketAddr,
        https: bool,
    ) -> Response {
        let mut app = app;
        if https {
            app = app.layer(axum::Extension(HttpsRequest));
        }
        app.layer(axum::Extension(axum::extract::ConnectInfo(peer)))
            .oneshot(request)
            .await
            .expect("response")
    }

    #[tokio::test]
    async fn hostile_host_and_forwarded_host_cannot_inject_a_redirect() {
        let app = app(config("https://canonical.example"));
        let peer: SocketAddr = "192.0.2.10:1234".parse().expect("peer");
        for host in ["evil.example", "canonical.example@evil.example", "evil.example:443"] {
            let mut req = request(host);
            req.headers_mut().insert(
                "x-forwarded-host",
                header::HeaderValue::from_static("evil.example"),
            );
            let response = response(app.clone(), req, peer, true).await;
            assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
            assert_eq!(
                response.headers().get(header::LOCATION).expect("location"),
                "https://canonical.example/"
            );
        }
    }

    #[tokio::test]
    async fn bare_upgrade_headers_do_not_bypass_canonicalization() {
        let app = app(config("https://canonical.example"));
        let request = HttpRequest::builder()
            .uri("/")
            .header(header::HOST, "evil.example")
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .body(Body::empty())
            .expect("request");
        let response = response(
            app,
            request,
            "192.0.2.10:1234".parse().expect("peer"),
            false,
        )
        .await;
        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    }

    #[tokio::test]
    async fn canonical_host_and_scheme_are_served_on_https() {
        let app = app(config("https://canonical.example"));
        let response = response(
            app,
            request("CANONICAL.example.:443"),
            "192.0.2.10:1234".parse().expect("peer"),
            true,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn plain_http_redirects_to_https_but_https_does_not_redirect_again() {
        let app = app(config("https://canonical.example"));
        let peer: SocketAddr = "192.0.2.10:1234".parse().expect("peer");
        let plain = response(app.clone(), request("canonical.example"), peer, false).await;
        assert_eq!(plain.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            plain.headers().get(header::LOCATION).expect("location"),
            "https://canonical.example/"
        );
        let secure = response(app, request("canonical.example"), peer, true).await;
        assert_eq!(secure.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn tls_redirect_switch_alone_also_closes_the_noncanonical_host_surface() {
        let mut config = config("https://canonical.example");
        config.redirect_to_access_url = false;
        config.tls = Some(libredev_config::TlsConfig {
            redirect_http_to_https: true,
            ..libredev_config::TlsConfig::default()
        });
        let app = app(config);
        let response = response(
            app,
            request("evil.example"),
            "192.0.2.10:1234".parse().expect("peer"),
            true,
        )
        .await;
        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            response.headers().get(header::LOCATION).expect("location"),
            "https://canonical.example/"
        );
    }

    #[tokio::test]
    async fn tls_upgrade_switch_does_not_downgrade_an_http_access_url() {
        let mut config = config("http://canonical.example");
        config.redirect_to_access_url = false;
        config.tls = Some(libredev_config::TlsConfig {
            redirect_http_to_https: true,
            ..libredev_config::TlsConfig::default()
        });
        let app = app(config);
        let response = response(
            app,
            request("canonical.example"),
            "192.0.2.10:1234".parse().expect("peer"),
            true,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn trusted_proxy_host_and_proto_are_honored_but_untrusted_ones_are_not() {
        let mut config = config("https://canonical.example");
        config.trusted_proxies = vec!["192.0.2.0/24".parse().expect("CIDR")];
        let app = app(config);
        let trusted: SocketAddr = "192.0.2.10:1234".parse().expect("peer");
        let untrusted: SocketAddr = "198.51.100.10:1234".parse().expect("peer");

        let forwarded = || {
            let mut request = request("internal.example");
            request.headers_mut().insert(
                "x-forwarded-host",
                header::HeaderValue::from_static("canonical.example"),
            );
            request.headers_mut().insert(
                "x-forwarded-proto",
                header::HeaderValue::from_static("https"),
            );
            request
        };
        assert_eq!(
            response(app.clone(), forwarded(), trusted, false)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            response(app, forwarded(), untrusted, false).await.status(),
            StatusCode::TEMPORARY_REDIRECT
        );
    }

    #[tokio::test]
    async fn redirect_only_listener_never_serves_the_application() {
        let mut config = config("https://canonical.example");
        config.redirect_to_access_url = false;
        let policy = CanonicalPolicy::from_config(&config);
        let app = Router::new()
            .route("/", get(|| async { "application" }))
            .route("/healthz", get(|| async { "probe" }))
            .layer(axum::middleware::from_fn_with_state(policy, canonicalize))
            .layer(axum::Extension(RedirectOnly));
        let response = app
            .oneshot(request("canonical.example"))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);

        let app = Router::new()
            .route("/", get(|| async { "application" }))
            .layer(axum::middleware::from_fn_with_state(
                CanonicalPolicy::from_config(&libredev_config::Deployment::default()),
                canonicalize,
            ))
            .layer(axum::Extension(RedirectOnly));
        let response = app.oneshot(request("canonical.example")).await.expect("response");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn probe_mesh_relay_wildcard_app_and_websocket_exceptions_pass_through() {
        let mut config = config("https://canonical.example");
        config.wildcard_domain = Some("apps.example".to_owned());
        config.path_apps = true;
        let app = app(config);
        let peer: SocketAddr = "192.0.2.10:1234".parse().expect("peer");

        for path in [
            "/healthz",
            "/readyz",
            "/api/v1/health",
            "/api/v1/mesh/coordinate",
            "/api/v1/relay/ws",
            "/derp",
        ] {
            let req = HttpRequest::builder()
                .uri(path)
                .header(header::HOST, "evil.example")
                .body(Body::empty())
                .expect("request");
            assert_eq!(
                response(app.clone(), req, peer, false).await.status(),
                StatusCode::OK,
                "{path}"
            );
        }

        let app_request = HttpRequest::builder()
            .uri("/")
            .header(header::HOST, "slug--workspace--owner.apps.example")
            .body(Body::empty())
            .expect("request");
        assert_eq!(
            response(app.clone(), app_request, peer, false).await.status(),
            StatusCode::OK
        );

        let path_app = HttpRequest::builder()
            .uri("/@owner/workspace/apps/slug")
            .header(header::HOST, "evil.example")
            .body(Body::empty())
            .expect("request");
        assert_eq!(
            response(app.clone(), path_app, peer, false).await.status(),
            StatusCode::OK
        );

        let websocket = HttpRequest::builder()
            .uri("/")
            .header(header::HOST, "evil.example")
            .header(header::CONNECTION, "keep-alive, Upgrade")
            .header(header::UPGRADE, "websocket")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("sec-websocket-version", "13")
            .body(Body::empty())
            .expect("request");
        assert_eq!(
            response(app, websocket, peer, false).await.status(),
            StatusCode::OK
        );
    }
}
