//! Wire contract for workspace-app proxy traffic: how a request is
//! recognized as app traffic, which identity it targets, and exactly which
//! headers may cross the proxy boundary in either direction.
//!
//! Subdomain traffic (the always-on form) arrives on a host inside the
//! configured wildcard zone whose leftmost label parses through
//! [`crate::apps::subdomain::parse_app_host`]. Path-form traffic (opt-in,
//! [`crate::ServerOptions::path_apps_enable`]) arrives on the dashboard
//! host under the decision-F6 grammar
//! `/@{owner}/{workspace}[.{agent}]/apps/{slug}/...` (specs 02/09/22/23);
//! the agent segment is optional and, when present, pins which agent's
//! app answers. Path requests share the dashboard origin,
//! so their grant cookie is scoped to the canonical path prefix and the
//! viewer must be the workspace owner (path access is forced to owner
//! level, spec 09 "Access control").

use http::header::{HeaderMap, HeaderName, HeaderValue};

use super::proxy::APP_GRANT_COOKIE;
use super::subdomain::{ParsedAppHost, parse_app_host};
use crate::middleware::csrf::{CSRF_COOKIE, SESSION_COOKIE, SESSION_COOKIE_LEGACY};

/// Query parameter carrying a single-use sign-in token through the
/// authorization hop (API-key clients cannot use the session cookie or a
/// URL fragment). Coder smuggles the API key in the redirect URL's
/// userinfo; a query parameter is the same mechanism without credentials
/// in the host part.
pub(crate) const APP_SIGNIN_PARAM: &str = "libredev_token";

/// The literal path segment between the workspace segment and the app
/// slug in a path-form request (`/@alice/dev.main/apps/vscode`).
const PATH_APPS_SEGMENT: &str = "apps";

/// Request headers the proxy never forwards upstream, beyond the ones
/// handled specially. Hop-by-hop entries are rewritten per hop by
/// definition; `Expect` is dropped so an upstream that ignores
/// `100-continue` cannot stall the pump; `Forwarded` is stripped, and
/// `Host`, `X-Forwarded-For`, and `X-Forwarded-Proto` are rebuilt from the
/// observed connection. `Cookie` is filtered per value (this deployment's
/// session, CSRF, and grant cookies are removed; the workload's own
/// cookies pass) and `Authorization` is deliberately forwarded: workload
/// servers behind the proxy legitimately authenticate tokens their own
/// clients hold (coder's posture).
static STRIPPED_REQUEST_HEADERS: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-proto",
    "expect",
];

/// Response headers the proxy never replays downstream. Hop-by-hop
/// entries are rebuilt from the framing the proxy actually uses;
/// `Access-Control-Allow-*` is removed because the same-origin view of the
/// app origin belongs to this deployment, `Vary: Origin` entries are
/// stripped so upstream caching keyed on origin cannot leak across
/// visitors, and `Set-Cookie` is filtered per value.
static STRIPPED_RESPONSE_HEADERS: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn stripped_request_names() -> impl Iterator<Item = HeaderName> + use<> {
    STRIPPED_REQUEST_HEADERS
        .iter()
        .filter_map(|name| name.parse().ok())
}

fn stripped_response_names() -> impl Iterator<Item = HeaderName> + use<> {
    STRIPPED_RESPONSE_HEADERS
        .iter()
        .filter_map(|name| name.parse().ok())
}

static X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
static X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

/// Names of this deployment's cookies; never forwarded to a workload.
fn is_libredev_cookie(name: &str) -> bool {
    name == SESSION_COOKIE
        || name == SESSION_COOKIE_LEGACY
        || name == CSRF_COOKIE
        || name == APP_GRANT_COOKIE
}

/// Rebuild a request's `Cookie` header dropping this deployment's
/// cookies; the freshly minted grant is appended by the proxy after
/// authorization, so an inbound grant never travels upstream unchanged.
fn filter_downstream_cookies(headers: &mut HeaderMap) {
    let Some(existing) = headers.remove(http::header::COOKIE) else {
        return;
    };
    let mut kept: Vec<String> = Vec::new();
    for value in std::slice::from_ref(&existing) {
        let Ok(text) = std::str::from_utf8(value.as_bytes()) else {
            continue;
        };
        for entry in text.split(';') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let name = entry.split('=').next().unwrap_or_default().trim();
            if !name.is_empty() && !is_libredev_cookie(name) {
                kept.push(entry.to_owned());
            }
        }
    }
    if !kept.is_empty()
        && let Ok(value) = HeaderValue::from_str(&kept.join("; "))
    {
        headers.insert(http::header::COOKIE, value);
    }
}

/// Rewrite upstream `Set-Cookie` values so they cannot scope themselves to
/// this deployment's domain: a `Domain` attribute is dropped (a host-only
/// cookie on the app origin is the most a workload may get); everything
/// else passes through untouched.
fn filter_upstream_cookies(headers: &mut HeaderMap) {
    // Snapshot every repeated Set-Cookie line before rewriting: `remove`
    // clears all values for the key but yields only one.
    let existing: Vec<HeaderValue> = headers
        .get_all(http::header::SET_COOKIE)
        .iter()
        .cloned()
        .collect();
    if existing.is_empty() {
        return;
    }
    headers.remove(http::header::SET_COOKIE);
    for value in existing {
        let Ok(text) = std::str::from_utf8(value.as_bytes()) else {
            continue;
        };
        let mut parts = text.split(';');
        let Some(pair) = parts.next() else { continue };
        let attributes: Vec<&str> = parts
            .map(str::trim)
            .filter(|attr| {
                !attr
                    .split('=')
                    .next()
                    .is_some_and(|key| key.eq_ignore_ascii_case("domain"))
            })
            .collect();
        let rewritten = if attributes.is_empty() {
            pair.to_owned()
        } else {
            format!("{pair}; {}", attributes.join("; "))
        };
        if let Ok(value) = HeaderValue::from_str(&rewritten) {
            headers.append(http::header::SET_COOKIE, value);
        }
    }
}

/// Apply the request-side contract: strip hop-by-hop entries and this
/// deployment's credentials, then rebuild `Host`, `X-Forwarded-For`, and
/// `X-Forwarded-Proto` for the workload's view.
pub(crate) fn strip_request_headers(
    headers: &mut HeaderMap,
    client_ip: &str,
    host: &str,
    forwarded_proto: &str,
) {
    for name in stripped_request_names() {
        headers.remove(&name);
    }
    headers.remove(http::header::HOST);
    filter_downstream_cookies(headers);
    if let Ok(value) = HeaderValue::from_str(host) {
        headers.insert(http::header::HOST, value);
    }
    if let Ok(value) = HeaderValue::from_str(client_ip) {
        headers.insert(X_FORWARDED_FOR.clone(), value);
    }
    if let Ok(value) = HeaderValue::from_str(forwarded_proto) {
        headers.insert(X_FORWARDED_PROTO.clone(), value);
    }
}

/// Apply the response-side contract before replaying an upstream head
/// downstream.
pub(crate) fn strip_response_headers(headers: &mut HeaderMap) {
    for name in stripped_response_names() {
        headers.remove(&name);
    }
    let cors_prefixed: Vec<HeaderName> = headers
        .keys()
        .filter(|name| name.as_str().starts_with("access-control-allow-"))
        .cloned()
        .collect();
    for name in cors_prefixed {
        headers.remove(&name);
    }
    if let Some(vary) = headers.remove(http::header::VARY) {
        let values: Vec<String> = std::str::from_utf8(vary.as_bytes())
            .ok()
            .into_iter()
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .filter(|v| !v.is_empty() && !v.eq_ignore_ascii_case("origin"))
            .map(ToOwned::to_owned)
            .collect();
        if !values.is_empty()
            && let Ok(value) = HeaderValue::from_str(&values.join(", "))
        {
            headers.insert(http::header::VARY, value);
        }
    }
    filter_upstream_cookies(headers);
}

/// The sign-in token smuggled through the authorization hop as
/// `?libredev_token=`, if present.
pub(crate) fn exchange_token(query: Option<&str>) -> Option<String> {
    let query = query?;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key.eq_ignore_ascii_case(APP_SIGNIN_PARAM))
        .map(|(_, value)| value.into_owned())
        .filter(|value| !value.is_empty())
}

/// The query string with the sign-in token removed (the cleaned URL the
/// browser is redirected to after a successful exchange). Parameter order
/// of the remaining pairs is preserved.
pub(crate) fn strip_exchange_param(path_and_query: &str) -> String {
    let (path, query) = path_and_query
        .split_once('?')
        .unwrap_or((path_and_query, ""));
    let pairs: Vec<String> = url::form_urlencoded::parse(query.as_bytes())
        .filter(|(key, _)| !key.eq_ignore_ascii_case(APP_SIGNIN_PARAM))
        .map(|(key, value)| format!("{key}={value}"))
        .collect();
    if pairs.is_empty() {
        return path.to_owned();
    }
    format!("{path}?{}", pairs.join("&"))
}

/// What the proxy recognized a request as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AppRoute {
    /// `{slug}--{workspace}--{owner}` or `{port}{s?}--{agent}--{workspace}--{owner}`
    /// on a wildcard-zone host.
    Subdomain(ParsedAppHost),
    /// `/@{owner}/{workspace}[.{agent}]/apps/{slug}/...` on the dashboard
    /// host (opt-in; decision F6).
    Path {
        /// Owner segment (compared case-insensitively against the viewer).
        owner: String,
        /// Workspace name.
        workspace: String,
        /// Optional agent segment (`dev.main` addresses agent `main`);
        /// `None` lets the workspace's own resolution answer.
        agent: Option<String>,
        /// App slug.
        slug: String,
    },
}

impl AppRoute {
    /// The identity the grant cookie binds to (`host` claim of
    /// [`crate::apps::AppGrantClaims`]). Subdomain routes bind to the
    /// exact lower-cased host; path routes share the dashboard host, so
    /// they additionally bind to their canonical path prefix: one valid
    /// grant never unlocks a different path app on the same host.
    pub(crate) fn identity(&self, host: &str) -> String {
        match self {
            Self::Subdomain(_) => host.to_ascii_lowercase(),
            Self::Path {
                owner,
                workspace,
                agent,
                slug,
            } => {
                let canonical = canonical_path_for(owner, workspace, agent.as_deref(), slug);
                format!("{}{canonical}", host.to_ascii_lowercase())
            }
        }
    }
}

/// The canonical path prefix of a path-form target (the grant cookie's
/// scope): `/@{owner}/{workspace}[.{agent}]/apps/{slug}`.
pub(crate) fn canonical_path_for(
    owner: &str,
    workspace: &str,
    agent: Option<&str>,
    slug: &str,
) -> String {
    match agent {
        Some(agent) => format!("/@{owner}/{workspace}.{agent}/{PATH_APPS_SEGMENT}/{slug}"),
        None => format!("/@{owner}/{workspace}/{PATH_APPS_SEGMENT}/{slug}"),
    }
}

/// The grant cookie path for a route: the canonical prefix for path-form
/// apps, root for everything else.
pub(crate) fn cookie_path_for(route: &AppRoute) -> String {
    match route {
        AppRoute::Path {
            owner,
            workspace,
            agent,
            slug,
        } => canonical_path_for(owner, workspace, agent.as_deref(), slug),
        AppRoute::Subdomain(_) => "/".to_owned(),
    }
}

/// Build the app grant cookie: host-only (no `Domain`), `HttpOnly` (the
/// token never needs to be read by page scripts: the proxy carries it,
/// unlike coder's sub-path cookie which its front-end shell attaches as a
/// header), `SameSite=Lax` (cross-site subresource requests must not carry
/// app credentials), and `Secure` whenever the request arrived over HTTPS.
pub(crate) fn app_grant_cookie(
    value: &str,
    route: &AppRoute,
    max_age: i64,
    secure: bool,
) -> String {
    let path = cookie_path_for(route);
    let mut cookie = format!(
        "{APP_GRANT_COOKIE}={value}; Path={path}; Max-Age={max_age}; HttpOnly; SameSite=Lax"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// Everything the proxy layer decides before touching storage.
#[derive(Debug)]
pub(crate) enum Classification {
    /// Not app traffic; continue down the router.
    Pass,
    /// App traffic. `forward_path` is the request target the workload
    /// should see (path-form requests have their canonical prefix
    /// removed); `identity` is the grant-bound identity for logging.
    App {
        route: AppRoute,
        forward_path: String,
        identity: String,
    },
    /// App-shaped request that cannot be routed; render the error page.
    Invalid { status: u16, reason: String },
}

/// Extract the path-form route from a request path plus the wire prefix it
/// matched (what the proxy strips to get the upstream path), or the
/// invalid-target reason. Accepts the decision-F6 grammar
/// `/@{owner}/{workspace}[.{agent}]/apps/{slug}` and a `%40`-encoded at
/// sign (hand-built links). Paths that merely start like the dashboard's
/// user routes - no `/apps/` segment, or no slug - belong to the SPA and
/// return `None`. `path` must already have gone through [`normalize_at`].
pub(crate) fn classify_path(path: &str) -> Option<Result<(AppRoute, String), String>> {
    let rest = path.strip_prefix("/@")?;
    let (owner, rest) = rest.split_once('/')?;
    let bad = |reason: String| Some(Err(reason));
    if !valid_name(owner) {
        return bad(format!("invalid owner segment {owner:?} in app path"));
    }
    let name_end = rest.find('/').unwrap_or(rest.len());
    let (name_segment, tail) = rest.split_at(name_end);
    let (workspace, agent) = match name_segment.split_once('.') {
        Some((workspace, agent)) if valid_name(workspace) && valid_name(agent) => {
            (workspace, Some(agent))
        }
        None if valid_name(name_segment) => (name_segment, None),
        _ => {
            return bad(format!(
                "invalid workspace segment {name_segment:?} in app path"
            ));
        }
    };
    // The remainder must be `/apps/{slug}...`; anything else is dashboard
    // (SPA) space, not proxy traffic.
    let after = tail.strip_prefix('/')?;
    let Some((segment, after)) = after.split_once('/') else {
        return None; // `/@alice/dev/apps` is the SPA's app-list route
    };
    if segment != PATH_APPS_SEGMENT {
        return None;
    }
    let slug = after.split('/').next().unwrap_or_default();
    if slug.is_empty() {
        return None; // no slug: nothing for the proxy to open
    }
    if !valid_slug(slug) {
        return bad(format!("invalid app slug {slug:?} in app path"));
    }
    let prefix = format!("/@{owner}/{name_segment}/{PATH_APPS_SEGMENT}/{slug}");
    Some(Ok((
        AppRoute::Path {
            owner: owner.to_owned(),
            workspace: workspace.to_owned(),
            agent: agent.map(str::to_owned),
            slug: slug.to_owned(),
        },
        prefix,
    )))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

fn valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && !slug.starts_with('-')
        && !slug.ends_with('-')
        && slug.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Percent-decode only the `%40` at-sign prefix (the path segments
/// themselves are passed through: the workload receives them verbatim).
fn normalize_at(path: &str) -> String {
    if path.len() >= 4 && path[..4].eq_ignore_ascii_case("/%40") {
        format!("/@{}", &path[4..])
    } else {
        path.to_owned()
    }
}

/// Decide whether a request is app traffic and what it targets.
///
/// * `host`: the `Host` header without any `:port` suffix (lower-casing
///   happens here; DNS names are case-insensitive).
/// * `wildcard`: the configured wildcard zone (`*.` stripped), if any.
/// * `path_apps`: the operator switch for the dashboard-hosted path form.
/// * `access_host`: the `access_url` host, if set; requests for exactly
///   that host are dashboard traffic even when it sits in the zone.
pub(crate) fn classify(
    host: &str,
    path: &str,
    wildcard: Option<&str>,
    path_apps: bool,
    access_host: Option<&str>,
) -> Classification {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let zone = wildcard.map(|zone| zone.trim_end_matches('.').to_ascii_lowercase());
    let path = normalize_at(path);

    if path_apps && let Some(result) = classify_path(&path) {
        return match result {
            Ok((route, matched_prefix)) => {
                let forward = path.strip_prefix(matched_prefix.as_str()).unwrap_or(&path);
                Classification::App {
                    identity: route.identity(&host),
                    forward_path: if forward.is_empty() {
                        "/".to_owned()
                    } else {
                        forward.to_owned()
                    },
                    route,
                }
            }
            Err(reason) => Classification::Invalid {
                status: http::StatusCode::NOT_FOUND.as_u16(),
                reason,
            },
        };
    }

    let Some(zone) = zone else {
        return Classification::Pass;
    };
    let in_zone = host == zone || host.ends_with(&format!(".{zone}"));
    if !in_zone || access_host.is_some_and(|access| access.eq_ignore_ascii_case(&host)) {
        return Classification::Pass;
    }
    match parse_app_host(&host) {
        Some(parsed) => Classification::App {
            identity: host.clone(),
            forward_path: path,
            route: AppRoute::Subdomain(parsed),
        },
        None => Classification::Invalid {
            status: http::StatusCode::BAD_REQUEST.as_u16(),
            reason: format!(
                "host {host:?} is inside the app wildcard zone but is not a well-formed app host"
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apps::subdomain::AppTarget;

    #[test]
    fn classifies_wildcard_hosts() {
        let Classification::App {
            route, identity, ..
        } = classify(
            "vscode--dev--alice.app.example.com",
            "/x/y",
            Some("app.example.com"),
            false,
            None,
        )
        else {
            panic!("expected app");
        };
        assert_eq!(identity, "vscode--dev--alice.app.example.com");
        match route {
            AppRoute::Subdomain(parsed) => {
                assert_eq!(
                    parsed.target,
                    AppTarget::SubdomainApp {
                        slug: "vscode".into()
                    }
                );
                assert_eq!(parsed.workspace, "dev");
                assert_eq!(parsed.owner, "alice");
            }
            AppRoute::Path { .. } => panic!("expected subdomain route"),
        }
    }

    #[test]
    fn non_app_hosts_pass_through_and_bad_labels_are_400() {
        let wildcard = Some("app.example.com");
        assert!(matches!(
            classify("my.example.com", "/", wildcard, false, None),
            Classification::Pass
        ));
        assert!(matches!(
            classify("app.example.com", "/", wildcard, false, None),
            Classification::Invalid { status: 400, .. }
        ));
        assert!(matches!(
            classify(
                "toolong--dev--alice.app.example.com",
                "/",
                wildcard,
                false,
                None
            ),
            Classification::App { .. }
        ));
        // Two dashes separate three labels, but `999999999999--dev--alice`
        // has an unparseable port: in-zone garbage is a 400, not a pass.
        let Classification::Invalid { reason, .. } =
            classify("--dev--alice.app.example.com", "/", wildcard, false, None)
        else {
            panic!("expected invalid");
        };
        assert!(reason.contains("not a well-formed app host"));
        // Without a wildcard configured nothing is app traffic.
        assert!(matches!(
            classify("vscode--dev--alice.example.com", "/", None, false, None),
            Classification::Pass
        ));
    }

    #[test]
    fn path_form_requires_flag_and_canonicalizes() {
        assert!(matches!(
            classify(
                "app.example.com",
                "/@alice/dev.main/apps/vscode/foo",
                Some("app.example.com"),
                false,
                None
            ),
            Classification::Invalid { .. }
        ));
        let Classification::App {
            route,
            forward_path,
            identity,
            ..
        } = classify(
            "libredev.example.com",
            "/@Alice/dev.main/apps/vscode/foo",
            None,
            true,
            Some("libredev.example.com"),
        )
        else {
            panic!("expected path app");
        };
        assert_eq!(
            route,
            AppRoute::Path {
                owner: "Alice".into(),
                workspace: "dev".into(),
                agent: Some("main".into()),
                slug: "vscode".into(),
            }
        );
        assert_eq!(forward_path, "/foo");
        assert_eq!(identity, "libredev.example.com/@Alice/dev.main/apps/vscode");

        // The agent segment is optional, and %40 normalizes to the same
        // canonical forward path.
        let Classification::App { route, .. } = classify(
            "libredev.example.com",
            "/%40alice/dev/apps/vs/bar",
            None,
            true,
            None,
        ) else {
            panic!("expected path app");
        };
        assert_eq!(
            route,
            AppRoute::Path {
                owner: "alice".into(),
                workspace: "dev".into(),
                agent: None,
                slug: "vs".into(),
            }
        );

        // Dashboard (SPA) space passes: the app-list route and a slugless
        // `/apps/` are not proxy traffic. A present-but-invalid slug is an
        // app-shaped 404.
        assert!(matches!(
            classify("h.example", "/@alice/dev/apps", None, true, None),
            Classification::Pass
        ));
        assert!(matches!(
            classify("h.example", "/@alice/dev/apps/-bad-", None, true, None),
            Classification::Invalid { status: 404, .. }
        ));
    }

    #[test]
    fn grant_cookie_shape() {
        let route = AppRoute::Subdomain(crate::apps::subdomain::ParsedAppHost {
            target: AppTarget::Port {
                port: 8080,
                agent_name: "dev".into(),
            },
            https_upstream: false,
            workspace: "dev".into(),
            owner: "alice".into(),
        });
        let cookie = app_grant_cookie("t", &route, 60, true);
        assert_eq!(
            cookie,
            "libredev_app_token=t; Path=/; Max-Age=60; HttpOnly; SameSite=Lax; Secure"
        );
        let path_route = AppRoute::Path {
            owner: "alice".into(),
            workspace: "dev".into(),
            agent: Some("main".into()),
            slug: "vs".into(),
        };
        let cookie = app_grant_cookie("t", &path_route, 60, false);
        assert!(cookie.starts_with("libredev_app_token=t; Path=/@alice/dev.main/apps/vs;"));
        assert!(cookie.contains("HttpOnly; SameSite=Lax"));
        assert!(!cookie.contains("Secure"));
        assert!(!cookie.contains("Domain="));
    }

    #[test]
    fn request_strips_drop_deployment_credentials_and_rebuild_forwarding() {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::COOKIE,
            HeaderValue::from_static(
                "__Host-libredev_session_token=s; libredev_session_token=l; libredev_csrf=c; libredev_app_token=g; theme=dark",
            ),
        );
        headers.insert("x-forwarded-for", HeaderValue::from_static("10.0.0.1"));
        headers.insert("forwarded", HeaderValue::from_static("for=10.0.0.1"));
        headers.insert(
            http::header::CONNECTION,
            HeaderValue::from_static("keep-alive"),
        );
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer app-token"),
        );
        strip_request_headers(
            &mut headers,
            "203.0.113.5",
            "vscode--dev--alice.app.example.com",
            "https",
        );
        assert_eq!(
            headers[http::header::COOKIE],
            "theme=dark",
            "libredev cookies stripped, workload cookies kept"
        );
        assert_eq!(headers["x-forwarded-for"], "203.0.113.5");
        assert_eq!(headers["host"], "vscode--dev--alice.app.example.com");
        assert_eq!(headers["x-forwarded-proto"], "https");
        assert_eq!(headers["authorization"], "Bearer app-token");
        assert!(!headers.contains_key("forwarded"));
        assert!(!headers.contains_key(http::header::CONNECTION));
    }

    #[test]
    fn response_strips_cors_vary_origin_and_cookie_domains() {
        let mut headers = HeaderMap::new();
        headers.insert("access-control-allow-origin", HeaderValue::from_static("*"));
        headers.insert(
            http::header::VARY,
            HeaderValue::from_static("Origin, Accept-Encoding"),
        );
        headers.append(
            http::header::SET_COOKIE,
            HeaderValue::from_static("sid=1; Domain=example.com; Path=/"),
        );
        headers.append(
            http::header::SET_COOKIE,
            HeaderValue::from_static("t=2; Secure"),
        );
        headers.insert(
            http::header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        strip_response_headers(&mut headers);
        assert!(!headers.contains_key("access-control-allow-origin"));
        assert!(!headers.contains_key(http::header::TRANSFER_ENCODING));
        assert_eq!(headers[http::header::VARY], "Accept-Encoding");
        let cookies: Vec<String> = headers
            .get_all(http::header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap_or_default().to_owned())
            .collect();
        assert_eq!(cookies, ["sid=1; Path=/", "t=2; Secure"]);
    }

    #[test]
    fn exchange_helpers_roundtrip() {
        assert_eq!(
            exchange_token(Some("libredev_token=abc&x=1")).as_deref(),
            Some("abc")
        );
        assert_eq!(exchange_token(Some("x=1")), None);
        assert_eq!(
            strip_exchange_param("/@a/dev.apps/vs?libredev_token=abc&x=1&y=2"),
            "/@a/dev.apps/vs?x=1&y=2"
        );
        assert_eq!(strip_exchange_param("/x?libredev_token=abc"), "/x");
        assert_eq!(strip_exchange_param("/x"), "/x");
    }
}
