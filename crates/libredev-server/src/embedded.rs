//! Embedded web surface (`embed-site` cargo feature).
//!
//! Spec 19 packaging: one artifact serves the API and the built web app.
//! The container image mounts the static `SvelteKit` bundle at `/embed/site`
//! (Dockerfile `site-build` stage), and a binary compiled with `embed-site`
//! serves that tree for browser navigation while the API's existence-hiding
//! 404 envelope (spec 17 section 2.1) keeps answering everything else.
//! `LIBREDEV_SITE_PATH` points the surface at a locally built `site/out`
//! for development.
//!
//! The fallback stays honest: a binary without the feature, or a machine
//! with no asset bundle, serves the API 404 envelope and nothing else. A
//! bundle without `index.html` counts as no bundle at all; "present but
//! empty" is a lie the health checks could not catch.

use std::{convert::Infallible, ffi::OsString, path::PathBuf};

use axum::{
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use libredev_common::RequestId;
use tower::{ServiceExt, service_fn, util::BoxCloneSyncService};
use tower_http::services::{ServeDir, ServeFile};

use crate::ApiError;

/// Whether this binary was compiled with the `embed-site` feature. Only a
/// feature build consults an asset bundle at runtime, and only when
/// [`site_root`] finds one.
pub const SITE_EMBEDDED: bool = cfg!(feature = "embed-site");

/// Operator knob pointing the web surface at a locally built bundle (dev
/// builds of `pnpm --dir site run build`); the packaged default
/// `/embed/site` always works inside the image.
const SITE_PATH_ENV: &str = "LIBREDEV_SITE_PATH";

/// Where the container image mounts the static bundle.
const PACKAGED_SITE_DIR: &str = "/embed/site";

/// API-owned root prefixes (beyond the mounted routes themselves): browser
/// navigation that lands here still gets the JSON envelope, so probing an
/// API path never receives HTML and the SPA never swallows an API 404.
const API_OWNED_EXACT: &[&str] = &["/api", "/oauth2"];
const API_OWNED_PREFIXES: &[&str] = &["/api/", "/oauth2/"];

/// Type-erased router fallback service. [`site_fallback_service`] and
/// [`api_fallback_service`] share it so `base_router` installs exactly one
/// fallback regardless of whether web assets are present.
pub type SiteFallback = BoxCloneSyncService<Request, Response, Infallible>;

/// CSP header value for responses served alongside the web bundle: the
/// fixed [`crate::middleware::security_headers::CSP`] with `sha256` hashes
/// for the inline bootstrap scripts the `SvelteKit` fallback page carries.
/// Installed as an `Extension` by `base_router`; `security_headers` swaps it
/// in when present. Hashes cover exact bytes, so this admits the bundle's
/// own bootstrap and nothing else.
#[derive(Clone, Debug)]
pub struct SiteCsp(pub String);

/// The mounted web surface: the router fallback and the CSP it requires.
pub struct SiteAssets {
    pub fallback: SiteFallback,
    pub csp: SiteCsp,
}

/// The directory whose `index.html` backs deep links, or `None` when this
/// build/environment combination carries no usable bundle. The feature
/// alone is not enough: the bundle must exist and contain `index.html`.
#[must_use]
pub fn site_root() -> Option<PathBuf> {
    resolve_root(std::env::var_os(SITE_PATH_ENV))
}

/// [`site_root`] with the environment lookup factored out for tests.
fn resolve_root(override_dir: Option<OsString>) -> Option<PathBuf> {
    if !SITE_EMBEDDED {
        return None;
    }
    let dir = override_dir.map_or_else(|| PathBuf::from(PACKAGED_SITE_DIR), PathBuf::from);
    dir.join("index.html").is_file().then_some(dir)
}

/// A fallback serving the embedded bundle for browser navigation and
/// delegating everything else to [`api_fallback_service`]; `None` when
/// [`site_root`] finds no assets.
pub fn site_assets() -> Option<SiteAssets> {
    let root = site_root()?;
    let index = std::fs::read(root.join("index.html")).ok()?;
    let csp = SiteCsp(csp_with_inline_hashes(&index));
    tracing::info!(site = %root.display(), "serving embedded web surface");
    Some(SiteAssets {
        fallback: spa_fallback_service(root),
        csp,
    })
}

/// The strict CSP with every inline `<script>` body of the fallback page
/// hashed into `script-src`, plus `'unsafe-inline'` for styles: the `Svelte`
/// runtime injects component `<style>` elements at mount time, exactly the
/// case the reference deployment's policy covers with `style-src 'self'
/// 'unsafe-inline'`. Scripts stay strict (hashes only).
fn csp_with_inline_hashes(html: &[u8]) -> String {
    let base = crate::middleware::security_headers::CSP
        .replace("style-src 'self';", "style-src 'self' 'unsafe-inline';");
    let hashes = inline_script_hashes(html);
    if hashes.is_empty() {
        return base;
    }
    base.replace(
        "script-src 'self';",
        &format!("script-src 'self' {};", hashes.join(" ")),
    )
}

/// `sha256` source hashes of the inline (no `src`) script bodies in an HTML
/// document, in document order. Parsing is deliberately narrow: only the
/// literal tag grammar the `SvelteKit` emitter produces.
fn inline_script_hashes(html: &[u8]) -> Vec<String> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use sha2::{Digest as _, Sha256};

    let text = String::from_utf8_lossy(html);
    let mut hashes = Vec::new();
    let mut cursor: &str = &text;
    while let Some(open) = cursor.find("<script") {
        let after_open = &cursor[open + "<script".len()..];
        let Some(tag_end) = after_open.find('>') else {
            break;
        };
        let body = &after_open[tag_end + 1..];
        let Some(close) = body.find("</script>") else {
            break;
        };
        if !after_open[..tag_end].to_ascii_lowercase().contains("src=") {
            hashes.push(format!(
                "'sha256-{}'",
                STANDARD.encode(Sha256::digest(&body[..close]))
            ));
        }
        cursor = &body[close + "</script>".len()..];
    }
    hashes
}

/// The fixed existence-hiding 404 envelope (spec 17 section 2.1) as a
/// fallback service: the whole surface when no bundle is present, and the
/// non-navigation branch when one is.
#[must_use]
pub fn api_fallback_service() -> SiteFallback {
    BoxCloneSyncService::new(service_fn(|request: Request| async move {
        tracing::debug!(path = %request.uri().path(), "unmatched route");
        let request_id = request_id(&request);
        Ok::<_, Infallible>(not_found_envelope(request_id))
    }))
}

/// Static file lookup first, SPA deep link second, envelope last: a GET or
/// HEAD outside the API prefixes is answered from disk when the bundle has
/// the file; a miss with `Accept: text/html` is a client-side route and
/// gets `index.html`; every other miss gets the envelope.
fn spa_fallback_service(root: PathBuf) -> SiteFallback {
    let files = ServeDir::new(&root);
    let index = ServeFile::new(root.join("index.html"));
    BoxCloneSyncService::new(service_fn(move |request: Request| {
        let files = files.clone();
        let index = index.clone();
        async move {
            let request_id = request_id(&request);
            let navigable = matches!(*request.method(), Method::GET | Method::HEAD)
                && !api_owned(request.uri().path());
            if !navigable {
                tracing::debug!(path = %request.uri().path(), "unmatched route");
                return Ok(not_found_envelope(request_id));
            }
            let wants_page = accepts_html(&request);
            match files.oneshot(request).await {
                Ok(response) if response.status() != StatusCode::NOT_FOUND => {
                    Ok(response.map(Body::new))
                }
                Ok(_) if wants_page => match index.oneshot(Request::new(Body::empty())).await {
                    Ok(response) => Ok(response.map(Body::new)),
                    Err(error) => {
                        tracing::warn!(%error, "embedded site index lookup failed");
                        Ok(not_found_envelope(request_id))
                    }
                },
                Ok(_) => Ok(not_found_envelope(request_id)),
                Err(error) => {
                    tracing::warn!(%error, "embedded site file lookup failed");
                    Ok(not_found_envelope(request_id))
                }
            }
        }
    }))
}

/// True when the request is a browser navigation (a top-level document
/// load, which is the only request whose Accept list prefers `text/html`).
fn accepts_html(request: &Request) -> bool {
    request
        .headers()
        .get_all(header::ACCEPT)
        .iter()
        .any(|value| {
            value
                .to_str()
                .is_ok_and(|value| value.contains("text/html"))
        })
}

fn api_owned(path: &str) -> bool {
    API_OWNED_EXACT.contains(&path)
        || API_OWNED_PREFIXES
            .iter()
            .any(|prefix| path.starts_with(prefix))
}

/// The envelope's correlation id, preferring the `request_id` middleware's
/// stamped extension exactly like `RequestIdExt` does.
fn request_id(request: &Request) -> String {
    request.extensions().get::<RequestId>().map_or_else(
        || RequestId::generate().to_string(),
        |id| id.as_str().to_owned(),
    )
}

fn not_found_envelope(request_id: String) -> Response {
    ApiError::with_request_id(libredev_common::Error::not_found(), request_id).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header::ACCEPT;

    fn make_bundle() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("index.html"),
            "<html>first account form</html>",
        )
        .expect("index");
        std::fs::create_dir_all(dir.path().join("assets")).expect("assets dir");
        std::fs::write(dir.path().join("assets/app.js"), "export const app = 1;").expect("asset");
        std::fs::create_dir_all(dir.path().join("login")).expect("login dir");
        std::fs::write(
            dir.path().join("login/index.html"),
            "<html>login page</html>",
        )
        .expect("login page");
        dir
    }

    fn request(method: Method, uri: &str, accept: &str) -> Request {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(ACCEPT, accept)
            .body(axum::body::Body::empty())
            .expect("request")
    }

    async fn body_of(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body");
        String::from_utf8(bytes.to_vec()).expect("utf-8")
    }

    async fn call(svc: &SiteFallback, req: Request) -> Response {
        svc.clone().oneshot(req).await.expect("infallible")
    }

    #[test]
    fn root_requires_feature_and_index() {
        // The bare unit-test environment must never claim a site: feature
        // builds still lack /embed/site on a dev machine, and an override
        // pointing at a bundle without index.html is no bundle.
        assert_eq!(site_assets().is_some(), site_root().is_some());
        let empty = tempfile::tempdir().expect("tempdir");
        assert!(resolve_root(Some(empty.path().into())).is_none());
        if SITE_EMBEDDED {
            let bundle = make_bundle();
            assert_eq!(
                resolve_root(Some(bundle.path().into())).as_deref(),
                Some(bundle.path())
            );
        } else {
            assert!(resolve_root(Some(make_bundle().path().into())).is_none());
        }
    }

    #[tokio::test]
    async fn navigation_serves_index_and_deep_links_fall_back() {
        let bundle = make_bundle();
        let svc = spa_fallback_service(bundle.path().to_path_buf());

        let root = call(&svc, request(Method::GET, "/", "text/html")).await;
        assert_eq!(root.status(), StatusCode::OK);
        assert!(body_of(root).await.contains("first account form"));

        // Static page directories win over the fallback.
        let login = call(&svc, request(Method::GET, "/login/", "text/html")).await;
        assert_eq!(login.status(), StatusCode::OK);
        assert!(body_of(login).await.contains("login page"));

        // Unknown deep link: client-side routing owns it.
        let deep = call(
            &svc,
            request(Method::GET, "/workspaces/abc/terminal", "text/html"),
        )
        .await;
        assert_eq!(deep.status(), StatusCode::OK);
        assert!(body_of(deep).await.contains("first account form"));
    }

    #[tokio::test]
    async fn assets_serve_regardless_of_accept() {
        let bundle = make_bundle();
        let svc = spa_fallback_service(bundle.path().to_path_buf());
        let asset = call(&svc, request(Method::GET, "/assets/app.js", "*/*")).await;
        assert_eq!(asset.status(), StatusCode::OK);
        assert!(body_of(asset).await.contains("export const app"));
    }

    #[tokio::test]
    async fn api_prefixes_and_non_navigation_keep_the_envelope() {
        let bundle = make_bundle();
        let svc = spa_fallback_service(bundle.path().to_path_buf());
        for req in [
            request(Method::GET, "/api/v1/definitely-not-routed", "text/html"),
            request(Method::GET, "/oauth2/definitely-not-routed", "text/html"),
            request(Method::GET, "/deep-but-not-a-browser", "application/json"),
            request(Method::POST, "/workspaces", "text/html"),
        ] {
            let response = call(&svc, req).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            assert_eq!(
                response
                    .headers()
                    .get(axum::http::header::CONTENT_TYPE)
                    .map(axum::http::HeaderValue::as_bytes),
                Some("application/json; charset=utf-8".as_bytes())
            );
            assert!(body_of(response).await.contains("NOT_FOUND"));
        }
    }

    #[tokio::test]
    async fn traversal_never_escapes_the_bundle() {
        let bundle = make_bundle();
        std::fs::write(bundle.path().join("../secret.txt"), "leaked").expect("secret");
        let svc = spa_fallback_service(bundle.path().to_path_buf());
        let response = call(
            &svc,
            request(
                Method::GET,
                "/../secret.txt",
                "text/html,application/xhtml+xml",
            ),
        )
        .await;
        let body = body_of(response).await;
        assert!(!body.contains("leaked"), "bundle escape served a file");
    }

    #[tokio::test]
    async fn api_fallback_service_answers_the_envelope() {
        let svc = api_fallback_service();
        let response = call(&svc, request(Method::GET, "/nothing-here", "text/html")).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(body_of(response).await.contains("NOT_FOUND"));
    }

    #[test]
    fn inline_hashes_cover_only_inline_bodies() {
        // Empty-body digest pins the encoding: sha256("") base64, the CSP
        // spelling browsers expect.
        let html = br#"<html><head><script src="/a.js"></script></head>
            <body><script></script><script type="module" src="/b.js"></script></body></html>"#;
        let hashes = inline_script_hashes(html);
        assert_eq!(
            hashes,
            vec!["'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='".to_owned()]
        );
        let csp = csp_with_inline_hashes(html);
        assert!(csp.contains(&format!("script-src 'self' {};", hashes[0])));
        assert!(
            csp.contains("object-src 'none'"),
            "other directives survived"
        );
        // No inline scripts: still the relaxed-style policy, unhashed.
        assert_eq!(
            csp_with_inline_hashes(b"<script src='/a.js'></script>"),
            crate::middleware::security_headers::CSP
                .replace("style-src 'self';", "style-src 'self' 'unsafe-inline';")
        );
    }
}
