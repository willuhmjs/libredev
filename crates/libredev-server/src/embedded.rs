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

use crate::{
    ApiError,
    middleware::csp::{AdditiveCspPolicy, CspError, ResponseClass, compose_csp},
};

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
/// in when present. Hashes cover exact bytes of the bundle's own bootstrap.
/// Validated additive origins are composed separately and never remove these
/// hashes.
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

/// Build the embedded baseline with every inline `<script>` body hashed into
/// `script-src`, plus the pre-existing `'unsafe-inline'` style exception: the
/// `Svelte` runtime injects component `<style>` elements at mount time. Scripts
/// stay strict (hashes only); additive origins are composed separately.
fn csp_with_inline_hashes_baseline(html: &[u8]) -> String {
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

/// Compose additive policy into the embedded baseline without discarding its
/// inline-script hashes, style exception, or `report-uri`.
///
/// # Errors
///
/// Returns [`CspError`] when the additions would replace a baseline restriction
/// (notably the default `frame-src 'none'`) or when the baseline is ambiguous.
pub fn csp_with_inline_hashes_and_additions(
    html: &[u8],
    additions: &AdditiveCspPolicy,
) -> Result<String, CspError> {
    compose_csp(
        &csp_with_inline_hashes_baseline(html),
        additions,
        ResponseClass::Embed,
    )
}

/// The embedded baseline with an empty additive list. Keeping this wrapper
/// preserves the existing `site_assets` path and its byte-identical default.
fn csp_with_inline_hashes(html: &[u8]) -> String {
    match csp_with_inline_hashes_and_additions(html, &AdditiveCspPolicy::default()) {
        Ok(composed) => composed,
        Err(_) => csp_with_inline_hashes_baseline(html),
    }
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
                && !api_owned(request.uri().path())
                && !install_owned(request.uri().path());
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

/// Install resources are never client-side routes. In particular, a missing
/// artifact must not receive the SPA's HTML document when curl sends an
/// Accept header that also includes text/html.
fn install_owned(path: &str) -> bool {
    path == "/install.sh"
        || path.starts_with("/install.sh/")
        || path == "/cli"
        || path.starts_with("/cli/")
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

/// Deployment-local CLI installation surface.
///
/// The Svelte `/install` page is a client route. This module owns the two
/// server-owned public resources it needs: a processed `/install.sh` template
/// and `/api/v1/cli-install` metadata. Artifact bytes are served only when they
/// are named by the release manifest for the running build; they are not a
/// general-purpose static-file exception.
pub mod cli_install {
    use std::{collections::BTreeMap, net::SocketAddr, path::Path};

    use axum::{
        body::Body,
        extract::{ConnectInfo, Path as AxumPath, Request, State},
        http::{HeaderMap, HeaderValue, StatusCode, header},
        response::{IntoResponse, Response},
        routing::get,
        Json, Router,
    };
    use libredev_common::buildinfo::BuildInfo;
    use serde::{Deserialize, Serialize};
    use sha2::{Digest as _, Sha256};
    use url::Url;

    use crate::{AppState, middleware::proxy_trust::ProxyTrust};

    use super::site_root;

    const MANIFEST_PATH: &str = "cli/manifest.json";
    const INSTALL_TEMPLATE_PATH: &str = "install.sh";
    const MAX_FORWARDED_BYTES: usize = 8 * 1024;
    const PLATFORMS: &[&str] = &[
        "linux-x86_64",
        "linux-aarch64",
        "macos-x86_64",
        "macos-aarch64",
        "windows-x86_64",
        "windows-aarch64",
    ];

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ReleaseError {
        Missing,
        InvalidManifest,
        VersionMismatch,
        ArtifactMissing,
        ChecksumMismatch,
    }

    impl ReleaseError {
        fn reason(self) -> &'static str {
            match self {
                Self::Missing | Self::ArtifactMissing => "artifacts-unavailable",
                Self::InvalidManifest => "invalid-artifact-metadata",
                Self::VersionMismatch => "version-mismatch",
                Self::ChecksumMismatch => "checksum-mismatch",
            }
        }
    }

    #[derive(Debug, Deserialize)]
    struct Manifest {
        version: String,
        commit: String,
        #[serde(deserialize_with = "deserialize_artifacts")]
        artifacts: BTreeMap<String, Artifact>,
    }

    #[derive(Debug, Deserialize)]
    struct Artifact {
        path: String,
        sha256: String,
    }

    /// JSON objects with duplicate platform keys are ambiguous even when a
    /// map deserializer would otherwise keep only the last value.
    fn deserialize_artifacts<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<String, Artifact>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ArtifactsVisitor;

        impl<'de> serde::de::Visitor<'de> for ArtifactsVisitor {
            type Value = BTreeMap<String, Artifact>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a map of unique CLI artifact platforms")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut artifacts = BTreeMap::new();
                while let Some((platform, artifact)) = map.next_entry::<String, Artifact>()? {
                    if artifacts.insert(platform.clone(), artifact).is_some() {
                        return Err(serde::de::Error::custom("duplicate CLI artifact platform"));
                    }
                }
                Ok(artifacts)
            }
        }

        deserializer.deserialize_map(ArtifactsVisitor)
    }

    #[derive(Debug)]
    struct Release {
        version: String,
        commit: String,
        artifacts: BTreeMap<String, Artifact>,
    }

    #[derive(Debug, Serialize)]
    struct ArtifactMetadata {
        platform: String,
        os: String,
        arch: String,
        url: String,
        sha256: String,
    }

    #[derive(Debug, Serialize)]
    struct Metadata {
        origin: Option<String>,
        version: String,
        commit: Option<String>,
        available: bool,
        reason: Option<&'static str>,
        artifacts: Vec<ArtifactMetadata>,
    }

    /// Root routes for the processed installer and manifest-approved artifacts.
    pub fn routes() -> Router<AppState> {
        Router::new()
            .route("/install.sh", get(script))
            .route("/cli/{*path}", get(artifact))
    }

    /// Public, credential-free installation metadata for the Svelte page.
    pub async fn metadata(State(state): State<AppState>, request: Request) -> Response {
        let root = site_root();
        let mut response = Json(metadata_for(&state.config, root.as_deref(), &request)).into_response();
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        response
    }

    async fn script(State(state): State<AppState>, request: Request) -> Response {
        let root = site_root();
        script_for(&state.config, root.as_deref(), &request)
    }

    async fn artifact(AxumPath(path): AxumPath<String>) -> Response {
        let root = site_root();
        artifact_for_request(root.as_deref(), &path)
    }

    /// Compose metadata without returning filesystem paths, configuration
    /// secrets, or artifact URLs when any part of the release is unavailable.
    fn metadata_for(
        config: &libredev_config::Deployment,
        root: Option<&Path>,
        request: &Request,
    ) -> Metadata {
        let build = BuildInfo::current();
        let origin = canonical_origin(config, request);
        let loaded = root.map(|root| load_release(root));
        let release = loaded
            .as_ref()
            .and_then(|result| result.as_ref().ok());
        let verification = match (&loaded, root) {
            (Some(Ok(release)), Some(root)) => verify_release(root, release),
            (Some(Err(error)), _) => Err(*error),
            _ => Err(ReleaseError::Missing),
        };
        let reason = if origin.is_none() {
            Some("origin-unavailable")
        } else {
            verification
                .as_ref()
                .err()
                .map(|error| (*error).reason())
        };
        let available = origin.is_some() && verification.is_ok();
        let commit = build
            .commit
            .clone()
            .or_else(|| release.map(|release| release.commit.clone()));
        let artifacts = if available {
            release
                .map(|release| {
                    release
                        .artifacts
                        .iter()
                        .filter_map(|(platform, artifact)| {
                            let (os, arch) = platform_parts(platform)?;
                            Some(ArtifactMetadata {
                                platform: platform.clone(),
                                os: os.to_owned(),
                                arch: arch.to_owned(),
                                url: format!("/{}", artifact.path),
                                sha256: artifact.sha256.clone(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        Metadata {
            origin,
            version: build.version,
            commit,
            available,
            reason,
            artifacts,
        }
    }

    /// Render the static source template only for a complete, verified release.
    fn script_for(
        config: &libredev_config::Deployment,
        root: Option<&Path>,
        request: &Request,
    ) -> Response {
        let Some(origin) = canonical_origin(config, request) else {
            return unavailable("origin-unavailable");
        };
        let Some(root) = root else {
            return unavailable("artifacts-unavailable");
        };
        let release = match load_release(root) {
            Ok(release) => release,
            Err(error) => return unavailable(error.reason()),
        };
        if let Err(error) = verify_release(root, &release) {
            return unavailable(error.reason());
        }
        let template = match read_release_regular(root, INSTALL_TEMPLATE_PATH) {
            Ok(template) => template,
            Err(error) => return unavailable(error.reason()),
        };
        let template = match String::from_utf8(template) {
            Ok(template) => template,
            Err(_) => return unavailable("invalid-artifact-metadata"),
        };
        match render_install_script(&template, &origin, &release) {
            Ok(rendered) => text_response(StatusCode::OK, rendered),
            Err(error) => unavailable(error.reason()),
        }
    }

    /// Serve exactly one manifest-approved binary or its checksum file. The
    /// binary hash is checked before either response is returned.
    fn artifact_for_request(root: Option<&Path>, requested: &str) -> Response {
        let Some(root) = root else {
            return artifact_error(ReleaseError::Missing);
        };
        let release = match load_release(root) {
            Ok(release) => release,
            Err(error) => return artifact_error(error),
        };
        let requested_path = format!("cli/{requested}");
        let selected = release.artifacts.values().find(|artifact| {
            requested_path.as_str() == artifact.path.as_str()
                || requested_path.as_str() == format!("{}.sha256", artifact.path).as_str()
        });
        let Some(artifact) = selected else {
            return artifact_error(ReleaseError::Missing);
        };
        let checksum_request =
            requested_path.as_str() == format!("{}.sha256", artifact.path).as_str();
        let binary = match read_verified_artifact(root, artifact) {
            Ok(binary) => binary,
            Err(error) => return artifact_error(error),
        };
        if !checksum_request {
            return bytes_response(binary, "application/octet-stream");
        }
        let checksum_path = format!("{}.sha256", artifact.path);
        let checksum = match read_release_regular(root, &checksum_path) {
            Ok(checksum) => checksum,
            Err(error) => return artifact_error(error),
        };
        let expected = artifact.sha256.to_ascii_lowercase();
        if parse_checksum(&checksum).as_deref() != Some(expected.as_str()) {
            return artifact_error(ReleaseError::ChecksumMismatch);
        }
        // Keep the binary read above as an explicit integrity check for the
        // checksum response too; `binary` is intentionally not returned here.
        drop(binary);
        bytes_response(checksum, "text/plain; charset=utf-8")
    }

    fn unavailable(reason: &str) -> Response {
        text_response(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("LibreDev CLI installation is unavailable: {reason}.\n"),
        )
    }

    fn artifact_error(error: ReleaseError) -> Response {
        let status = if error == ReleaseError::ChecksumMismatch {
            StatusCode::CONFLICT
        } else {
            StatusCode::NOT_FOUND
        };
        text_response(
            status,
            format!("LibreDev CLI artifact unavailable: {}.\n", error.reason()),
        )
    }

    fn text_response(status: StatusCode, body: String) -> Response {
        match Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from(body))
        {
            Ok(response) => response,
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }

    fn bytes_response(bytes: Vec<u8>, content_type: &'static str) -> Response {
        match Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, content_type)
            .header(
                header::CACHE_CONTROL,
                "public, max-age=31536000, immutable",
            )
            .body(Body::from(bytes))
        {
            Ok(response) => response,
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }

    /// Read a manifest and validate its closed, URL-relative release shape.
    /// No request-controlled path is accepted here.
    fn load_release(root: &Path) -> Result<Release, ReleaseError> {
        let bytes = read_release_regular(root, MANIFEST_PATH)?;
        let manifest: Manifest =
            serde_json::from_slice(&bytes).map_err(|_| ReleaseError::InvalidManifest)?;
        let build = BuildInfo::current();
        if manifest.version.as_str() != build.version.as_str() {
            return Err(ReleaseError::VersionMismatch);
        }
        if let Some(commit) = build.commit.as_deref()
            && manifest.commit.as_str() != commit
        {
            return Err(ReleaseError::VersionMismatch);
        }
        if !safe_component(&manifest.version)
            || !safe_component(&manifest.commit)
            || manifest.artifacts.len() != PLATFORMS.len()
            || manifest
                .artifacts
                .keys()
                .any(|platform| !PLATFORMS.contains(&platform.as_str()))
        {
            return Err(ReleaseError::InvalidManifest);
        }
        for platform in PLATFORMS {
            let artifact = manifest
                .artifacts
                .get(*platform)
                .ok_or(ReleaseError::InvalidManifest)?;
            let (os, _) = platform_parts(platform).ok_or(ReleaseError::InvalidManifest)?;
            let filename = if os == "windows" {
                "libredev.exe"
            } else {
                "libredev"
            };
            let expected_path = format!(
                "cli/{}/{}/{}/{}",
                manifest.version, manifest.commit, platform, filename
            );
            if artifact.path != expected_path
                || !safe_relative_path(&artifact.path)
                || !valid_sha256(&artifact.sha256)
            {
                return Err(ReleaseError::InvalidManifest);
            }
            if !regular_release_file(root, &artifact.path)
                || !regular_release_file(root, &format!("{}.sha256", artifact.path))
            {
                return Err(ReleaseError::ArtifactMissing);
            }
        }
        Ok(Release {
            version: manifest.version,
            commit: manifest.commit,
            artifacts: manifest.artifacts,
        })
    }

    fn verify_release(root: &Path, release: &Release) -> Result<(), ReleaseError> {
        for artifact in release.artifacts.values() {
            read_verified_artifact(root, artifact)?;
            verify_checksum_file(root, artifact)?;
        }
        Ok(())
    }

    fn verify_checksum_file(root: &Path, artifact: &Artifact) -> Result<(), ReleaseError> {
        let checksum = read_release_regular(root, &format!("{}.sha256", artifact.path))?;
        let expected = artifact.sha256.to_ascii_lowercase();
        if parse_checksum(&checksum).as_deref() != Some(expected.as_str()) {
            return Err(ReleaseError::ChecksumMismatch);
        }
        Ok(())
    }

    fn read_verified_artifact(root: &Path, artifact: &Artifact) -> Result<Vec<u8>, ReleaseError> {
        let bytes = read_release_regular(root, &artifact.path)?;
        let actual = hex::encode(Sha256::digest(&bytes));
        if actual != artifact.sha256.to_ascii_lowercase() {
            return Err(ReleaseError::ChecksumMismatch);
        }
        Ok(bytes)
    }

    fn read_release_regular(root: &Path, relative: &str) -> Result<Vec<u8>, ReleaseError> {
        if !regular_release_file(root, relative) {
            return Err(ReleaseError::Missing);
        }
        std::fs::read(root.join(relative)).map_err(|_| ReleaseError::Missing)
    }

    /// Reject symlinks at every component, not just the final file. This keeps
    /// a manifest-approved relative path from escaping through a linked
    /// directory in a hand-assembled or externally supplied site bundle.
    fn regular_release_file(root: &Path, relative: &str) -> bool {
        if !safe_relative_path(relative) {
            return false;
        }
        let parts: Vec<&str> = relative.split('/').collect();
        let mut current = root.to_path_buf();
        for (index, part) in parts.iter().enumerate() {
            current.push(*part);
            let Ok(metadata) = std::fs::symlink_metadata(&current) else {
                return false;
            };
            let file_type = metadata.file_type();
            if file_type.is_symlink() {
                return false;
            }
            if index + 1 == parts.len() {
                if !file_type.is_file() {
                    return false;
                }
            } else if !file_type.is_dir() {
                return false;
            }
        }
        !parts.is_empty()
    }

    fn parse_checksum(bytes: &[u8]) -> Option<String> {
        let text = std::str::from_utf8(bytes).ok()?;
        let mut lines = text.lines().filter(|line| !line.trim().is_empty());
        let first = lines.next()?.split_whitespace().next()?;
        if lines.next().is_some() || !valid_sha256(first) {
            return None;
        }
        Some(first.to_ascii_lowercase())
    }

    fn valid_sha256(value: &str) -> bool {
        value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
    }

    fn platform_parts(platform: &str) -> Option<(&str, &str)> {
        let (os, arch) = platform.split_once('-')?;
        if matches!(os, "linux" | "macos" | "windows")
            && matches!(arch, "x86_64" | "aarch64")
        {
            Some((os, arch))
        } else {
            None
        }
    }

    fn safe_component(value: &str) -> bool {
        !value.is_empty()
            && value != "."
            && !value.contains("..")
            && value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+')
            })
    }

    fn safe_relative_path(value: &str) -> bool {
        !value.is_empty()
            && !value.starts_with('/')
            && !value.contains('\\')
            && value.split('/').all(|part| {
                !part.is_empty() && part != "." && part != ".."
            })
    }

    fn install_digest_marker(platform: &str) -> String {
        format!(
            "__LIBREDEV_SHA256_{}__",
            platform.replace('-', "_").to_ascii_uppercase()
        )
    }

    /// Replace only the explicitly marked origin, identity, and six platform
    /// digest assignments. Values are single-quote escaped; missing or
    /// unresolved markers fail closed so the client never falls back to a
    /// sidecar-only trust decision.
    fn render_install_script(
        template: &str,
        origin: &str,
        release: &Release,
    ) -> Result<String, ReleaseError> {
        let markers = [
            "__LIBREDEV_ORIGIN__",
            "__LIBREDEV_VERSION__",
            "__LIBREDEV_COMMIT__",
        ];
        if markers.iter().any(|marker| !template.contains(*marker)) {
            return Err(ReleaseError::InvalidManifest);
        }
        let mut rendered = template.to_owned();
        for (marker, value) in [
            (markers[0], shell_quote(origin)),
            (markers[1], shell_quote(&release.version)),
            (markers[2], shell_quote(&release.commit)),
        ] {
            rendered = rendered.replace(marker, value.as_str());
        }
        for platform in PLATFORMS {
            let artifact = release
                .artifacts
                .get(*platform)
                .ok_or(ReleaseError::InvalidManifest)?;
            if !valid_sha256(&artifact.sha256) {
                return Err(ReleaseError::InvalidManifest);
            }
            let marker = install_digest_marker(platform);
            if !template.contains(&marker) {
                return Err(ReleaseError::InvalidManifest);
            }
            rendered = rendered.replace(&marker, shell_quote(&artifact.sha256).as_str());
        }
        if rendered.contains("__LIBREDEV_") {
            return Err(ReleaseError::InvalidManifest);
        }
        Ok(rendered)
    }

    fn shell_quote(value: &str) -> String {
        format!("'{}'", value.replace('\'', "'\"'\"'"))
    }

    /// The canonical access URL wins unconditionally. With no access URL, a
    /// public origin is available only from a trusted proxy's forwarded
    /// host/proto pair; direct Host and untrusted forwarding headers are never
    /// used for installation metadata.
    fn canonical_origin(
        config: &libredev_config::Deployment,
        request: &Request,
    ) -> Option<String> {
        if let Some(access_url) = config.access_url.as_ref() {
            return public_origin(access_url);
        }
        let peer = request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(address)| address.ip());
        let trusted = peer.is_some_and(|ip| ProxyTrust::from_config(config).is_trusted(ip));
        if trusted {
            forwarded_origin(request.headers())
        } else {
            None
        }
    }

    fn public_origin(url: &Url) -> Option<String> {
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return None;
        }
        let origin = url.origin().ascii_serialization();
        if origin == "null" {
            return None;
        }
        Some(origin.trim_end_matches('/').to_owned())
    }

    fn forwarded_origin(headers: &HeaderMap) -> Option<String> {
        let has_forwarded = headers.contains_key(header::FORWARDED);
        let has_x_host = headers.contains_key("x-forwarded-host");
        let has_x_proto = headers.contains_key("x-forwarded-proto");
        // Mixed forwarding grammars are ambiguous. Refuse them rather than
        // selecting whichever value happens to be parsed first.
        if has_forwarded && (has_x_host || has_x_proto) {
            return None;
        }
        if has_forwarded {
            parse_forwarded_origin(headers)
        } else if has_x_host || has_x_proto {
            parse_x_forwarded_origin(headers)
        } else {
            None
        }
    }

    fn parse_x_forwarded_origin(headers: &HeaderMap) -> Option<String> {
        let host = single_header(headers, "x-forwarded-host")?;
        let proto = single_header(headers, "x-forwarded-proto")?;
        origin_from_parts(proto, host)
    }

    fn parse_forwarded_origin(headers: &HeaderMap) -> Option<String> {
        let value = single_header(headers, header::FORWARDED.as_str())?;
        let mut elements = value.split(',');
        let element = elements.next()?;
        if elements.next().is_some() {
            return None;
        }
        let mut host = None;
        let mut proto = None;
        for parameter in element.split(';') {
            let (name, value) = parameter.trim().split_once('=')?;
            let value = header_param(value)?;
            if name.trim().eq_ignore_ascii_case("host") {
                if host.replace(value).is_some() {
                    return None;
                }
            } else if name.trim().eq_ignore_ascii_case("proto") {
                if proto.replace(value).is_some() {
                    return None;
                }
            }
        }
        origin_from_parts(proto?, host?)
    }

    fn header_param(value: &str) -> Option<&str> {
        let value = value.trim();
        if let Some(inner) = value.strip_prefix('"') {
            inner.strip_suffix('"')
        } else if value.contains('"') {
            None
        } else {
            Some(value)
        }
    }

    fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
        let mut values = headers.get_all(name).iter();
        let value = values.next()?.to_str().ok()?;
        if values.next().is_some() || value.len() > MAX_FORWARDED_BYTES {
            return None;
        }
        Some(value)
    }

    fn origin_from_parts(proto: &str, authority: &str) -> Option<String> {
        let proto = proto.trim().to_ascii_lowercase();
        let authority = authority.trim();
        if !matches!(proto.as_str(), "http" | "https")
            || authority.is_empty()
            || authority.chars().any(|character| {
                character.is_whitespace()
                    || matches!(character, '/' | '\\' | '?' | '#' | '@')
            })
        {
            return None;
        }
        let url = Url::parse(&format!("{proto}://{authority}")).ok()?;
        if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
            return None;
        }
        public_origin(&url)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use axum::http::Method;
        use tempfile::TempDir;

        fn request(headers: &[(&str, &str)]) -> Request {
            let mut builder = Request::builder()
                .method(Method::GET)
                .uri("/api/v1/cli-install");
            for (name, value) in headers {
                builder = builder.header(*name, *value);
            }
            builder.body(Body::empty()).expect("request")
        }

        fn install_template() -> String {
            let mut template = "ORIGIN=__LIBREDEV_ORIGIN__\nVERSION=__LIBREDEV_VERSION__\nCOMMIT=__LIBREDEV_COMMIT__\n".to_owned();
            for platform in PLATFORMS {
                let variable = platform.replace('-', "_").to_ascii_uppercase();
                template.push_str(&format!(
                    "SHA256_{variable}={}\n",
                    install_digest_marker(platform)
                ));
            }
            template
        }

        fn write_release(root: &Path, version: &str, commit: &str) {
            let mut artifacts = serde_json::Map::new();
            for platform in PLATFORMS {
                let (os, _) = platform_parts(platform).expect("test platform");
                let filename = if os == "windows" {
                    "libredev.exe"
                } else {
                    "libredev"
                };
                let relative = format!("cli/{version}/{commit}/{platform}/{filename}");
                let path = root.join(&relative);
                std::fs::create_dir_all(path.parent().expect("artifact parent"))
                    .expect("artifact directory");
                let bytes = format!("test binary for {platform}").into_bytes();
                std::fs::write(&path, &bytes).expect("artifact");
                let sha256 = hex::encode(Sha256::digest(&bytes));
                std::fs::write(
                    root.join(format!("{relative}.sha256")),
                    format!("{sha256}  {filename}\n"),
                )
                .expect("checksum");
                artifacts.insert(
                    (*platform).to_owned(),
                    serde_json::json!({ "path": relative, "sha256": sha256 }),
                );
            }
            let manifest = serde_json::json!({
                "version": version,
                "commit": commit,
                "artifacts": artifacts,
            });
            std::fs::create_dir_all(root.join("cli")).expect("cli directory");
            std::fs::write(
                root.join(MANIFEST_PATH),
                serde_json::to_vec(&manifest).expect("manifest"),
            )
            .expect("manifest file");
            std::fs::write(root.join(INSTALL_TEMPLATE_PATH), install_template())
                .expect("install template");
        }

        fn read_manifest(root: &Path) -> serde_json::Value {
            serde_json::from_slice(
                &std::fs::read(root.join(MANIFEST_PATH)).expect("manifest file"),
            )
            .expect("manifest JSON")
        }

        fn write_manifest(root: &Path, manifest: &serde_json::Value) {
            std::fs::write(
                root.join(MANIFEST_PATH),
                serde_json::to_vec(manifest).expect("manifest JSON"),
            )
            .expect("manifest file");
        }

        fn temp_release() -> (TempDir, String, String) {
            let dir = tempfile::tempdir().expect("tempdir");
            let build = BuildInfo::current();
            let version = build.version;
            let commit = build
                .commit
                .unwrap_or_else(|| "0123456789abcdef0123456789abcdef01234567".to_owned());
            write_release(dir.path(), &version, &commit);
            (dir, version, commit)
        }

        #[test]
        fn canonical_access_url_ignores_host_and_forwarded_headers() {
            let mut config = libredev_config::Deployment::default();
            config.access_url = Some(
                Url::parse("https://canonical.example/base?token=do-not-expose")
                    .expect("access URL"),
            );
            let request = request(&[
                ("host", "evil.example"),
                ("forwarded", "host=evil.example;proto=http"),
            ]);
            assert_eq!(
                canonical_origin(&config, &request).as_deref(),
                Some("https://canonical.example")
            );
            let metadata = metadata_for(&config, None, &request);
            assert!(!metadata.available);
            assert!(!serde_json::to_string(&metadata)
                .expect("metadata JSON")
                .contains("do-not-expose"));
        }

        #[test]
        fn untrusted_forwarding_cannot_invent_an_origin() {
            let config = libredev_config::Deployment::default();
            let request = request(&[
                ("host", "evil.example"),
                ("x-forwarded-host", "evil.example"),
                ("x-forwarded-proto", "https"),
            ]);
            assert_eq!(canonical_origin(&config, &request), None);
        }

        #[test]
        fn trusted_proxy_forwarding_is_explicit_and_validated() {
            let mut config = libredev_config::Deployment::default();
            config.trusted_proxies = vec!["127.0.0.0/8".parse().expect("CIDR")];
            let mut request = request(&[(
                "forwarded",
                "host=proxy.example;proto=https",
            )]);
            request.extensions_mut().insert(ConnectInfo(
                "127.0.0.1:4321".parse::<SocketAddr>().expect("peer"),
            ));
            assert_eq!(
                canonical_origin(&config, &request).as_deref(),
                Some("https://proxy.example")
            );
        }

        #[tokio::test]
        async fn script_injection_uses_release_identity_not_request_host() {
            let (dir, version, commit) = temp_release();
            let mut config = libredev_config::Deployment::default();
            config.access_url = Some(Url::parse("https://canonical.example").expect("URL"));
            let request = request(&[("host", "evil.example")]);
            let response = script_for(&config, Some(dir.path()), &request);
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .expect("body");
            let body = String::from_utf8(body.to_vec()).expect("UTF-8");
            assert!(body.contains("'https://canonical.example'"));
            assert!(body.contains(format!("'{version}'").as_str()));
            assert!(body.contains(format!("'{commit}'").as_str()));
            let release = load_release(dir.path()).expect("valid staged release");
            assert_eq!(release.artifacts.len(), PLATFORMS.len());
            for artifact in release.artifacts.values() {
                assert!(body.contains(&shell_quote(&artifact.sha256)));
            }
            assert!(!body.contains("evil.example"));
            assert!(!body.contains("__LIBREDEV_"));
        }

        #[tokio::test]
        async fn missing_artifact_is_honestly_unavailable() {
            let (dir, version, commit) = temp_release();
            let mut config = libredev_config::Deployment::default();
            config.access_url = Some(Url::parse("https://canonical.example").expect("URL"));
            std::fs::remove_file(dir.path().join(format!(
                "cli/{version}/{commit}/linux-x86_64/libredev"
            )))
            .expect("remove artifact");
            let request = request(&[]);
            let metadata = metadata_for(&config, Some(dir.path()), &request);
            assert!(!metadata.available);
            assert_eq!(metadata.reason, Some("artifacts-unavailable"));
            assert!(metadata.artifacts.is_empty());
            let response = script_for(&config, Some(dir.path()), &request);
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .expect("body");
            assert!(String::from_utf8(body.to_vec())
                .expect("UTF-8")
                .contains("unavailable"));
        }

        #[tokio::test]
        async fn checksum_mismatch_refuses_metadata_script_and_artifact() {
            let (dir, version, commit) = temp_release();
            let mut config = libredev_config::Deployment::default();
            config.access_url = Some(Url::parse("https://canonical.example").expect("URL"));
            let artifact = format!("cli/{version}/{commit}/linux-x86_64/libredev");
            std::fs::write(dir.path().join(&artifact), b"tampered").expect("tamper");
            let request = request(&[]);
            let metadata = metadata_for(&config, Some(dir.path()), &request);
            assert!(!metadata.available);
            assert_eq!(metadata.reason, Some("checksum-mismatch"));
            assert!(metadata.artifacts.is_empty());
            assert_eq!(
                script_for(&config, Some(dir.path()), &request).status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
            let response = artifact_for_request(
                Some(dir.path()),
                &format!("{version}/{commit}/linux-x86_64/libredev"),
            );
            assert_eq!(response.status(), StatusCode::CONFLICT);
            let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .expect("body");
            assert!(String::from_utf8(body.to_vec())
                .expect("UTF-8")
                .contains("checksum-mismatch"));
        }

        #[test]
        fn release_version_mismatch_is_refused() {
            let dir = tempfile::tempdir().expect("tempdir");
            write_release(dir.path(), "0.0.0-not-this-build", "abc123");
            let mut config = libredev_config::Deployment::default();
            config.access_url = Some(Url::parse("https://canonical.example").expect("URL"));
            let request = request(&[]);
            let metadata = metadata_for(&config, Some(dir.path()), &request);
            assert!(!metadata.available);
            assert_eq!(metadata.reason, Some("version-mismatch"));
            assert!(metadata.artifacts.is_empty());
            assert_eq!(
                script_for(&config, Some(dir.path()), &request).status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }

        #[test]
        fn staged_release_requires_exact_platform_aware_paths() {
            assert!(!safe_component("."));
            assert!(!safe_component(".."));
            let (dir, version, commit) = temp_release();
            let release = load_release(dir.path()).expect("correctly staged release");
            for platform in PLATFORMS {
                let (os, _) = platform_parts(platform).expect("test platform");
                let filename = if os == "windows" {
                    "libredev.exe"
                } else {
                    "libredev"
                };
                assert_eq!(
                    release.artifacts[*platform].path,
                    format!("cli/{version}/{commit}/{platform}/{filename}")
                );
            }
            let mut config = libredev_config::Deployment::default();
            config.access_url = Some(Url::parse("https://canonical.example").expect("URL"));
            let metadata = metadata_for(&config, Some(dir.path()), &request(&[]));
            assert!(metadata.available, "staged release must be available");
            assert_eq!(metadata.reason, None);
            assert_eq!(metadata.artifacts.len(), PLATFORMS.len());
            for artifact in &metadata.artifacts {
                let approved = release.artifacts.get(&artifact.platform).expect("platform");
                assert_eq!(artifact.url, format!("/{}", approved.path));
            }

            let mutations = [
                (
                    "linux-x86_64",
                    format!("cli/{version}/{commit}/libredev"),
                ),
                (
                    "linux-x86_64",
                    format!("cli/9.9.9/{commit}/linux-x86_64/libredev"),
                ),
                (
                    "linux-x86_64",
                    format!("cli/{version}/wrong-commit/linux-x86_64/libredev"),
                ),
                (
                    "linux-x86_64",
                    format!("cli/{version}/{commit}/linux-aarch64/libredev"),
                ),
                (
                    "windows-x86_64",
                    format!("cli/{version}/{commit}/windows-x86_64/libredev"),
                ),
                (
                    "linux-x86_64",
                    format!("cli/{version}/{commit}/linux-x86_64/../libredev"),
                ),
                (
                    "linux-x86_64",
                    format!("cli/{version}/{commit}/linux-x86_64/libredev/extra"),
                ),
            ];
            for (platform, wrong_path) in mutations {
                let (dir, _, _) = temp_release();
                let mut manifest = read_manifest(dir.path());
                manifest["artifacts"][platform]["path"] = serde_json::json!(wrong_path);
                write_manifest(dir.path(), &manifest);
                assert!(
                    matches!(
                        load_release(dir.path()),
                        Err(ReleaseError::InvalidManifest)
                    ),
                    "ambiguous artifact path was accepted for {platform}"
                );
            }
        }

        #[test]
        fn staged_release_rejects_missing_unknown_and_duplicate_platforms() {
            let (dir, _, _) = temp_release();
            let mut manifest = read_manifest(dir.path());
            manifest["artifacts"]
                .as_object_mut()
                .expect("artifact map")
                .remove("macos-aarch64");
            write_manifest(dir.path(), &manifest);
            assert!(matches!(
                load_release(dir.path()),
                Err(ReleaseError::InvalidManifest)
            ));

            let (dir, _, _) = temp_release();
            let mut manifest = read_manifest(dir.path());
            let artifacts = manifest["artifacts"].as_object_mut().expect("artifact map");
            let artifact = artifacts.remove("linux-x86_64").expect("linux artifact");
            artifacts.insert("plan9-x86_64".to_owned(), artifact);
            write_manifest(dir.path(), &manifest);
            assert!(matches!(
                load_release(dir.path()),
                Err(ReleaseError::InvalidManifest)
            ));

            let (dir, _, _) = temp_release();
            let manifest = read_manifest(dir.path());
            let mut raw = serde_json::to_string(&manifest).expect("manifest JSON");
            let duplicate = serde_json::json!({
                "path": "cli/duplicate/libredev",
                "sha256": "0".repeat(64),
            });
            let entry = format!("\"linux-x86_64\":{duplicate},");
            raw = raw.replacen(
                "\"artifacts\":{",
                &format!("\"artifacts\":{{{entry}"),
                1,
            );
            std::fs::write(dir.path().join(MANIFEST_PATH), raw).expect("duplicate manifest");
            assert!(matches!(
                load_release(dir.path()),
                Err(ReleaseError::InvalidManifest)
            ));
        }

        #[test]
        fn script_refuses_a_missing_platform_digest_marker() {
            let (dir, _, _) = temp_release();
            let template_path = dir.path().join(INSTALL_TEMPLATE_PATH);
            let template = std::fs::read_to_string(&template_path).expect("install template");
            let marker = install_digest_marker("linux-x86_64");
            std::fs::write(&template_path, template.replace(&marker, "'missing'"))
                .expect("incomplete template");
            let mut config = libredev_config::Deployment::default();
            config.access_url = Some(Url::parse("https://canonical.example").expect("URL"));
            assert_eq!(
                script_for(&config, Some(dir.path()), &request(&[])).status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }

        #[test]
        fn shell_quoting_does_not_leave_template_markers() {
            let (dir, _, _) = temp_release();
            let release = load_release(dir.path()).expect("valid staged release");
            let template = std::fs::read_to_string(dir.path().join(INSTALL_TEMPLATE_PATH))
                .expect("install template");
            let rendered = render_install_script(
                &template,
                "https://canonical.example",
                &release,
            )
            .expect("render");
            assert!(rendered.contains("'https://canonical.example'"));
            for artifact in release.artifacts.values() {
                assert!(rendered.contains(&shell_quote(&artifact.sha256)));
            }
            assert!(!rendered.contains("__LIBREDEV_"));
            assert_eq!(shell_quote("a'b"), "'a'\"'\"'b'");
        }
    }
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

    #[test]
    fn install_resources_never_use_the_spa_fallback() {
        assert!(install_owned("/install.sh"));
        assert!(install_owned("/install.sh/missing"));
        assert!(install_owned("/cli"));
        assert!(install_owned("/cli/1.2.3/abc/linux-x86_64/libredev"));
        assert!(!install_owned("/install"));
        assert!(!install_owned("/workspaces"));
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

    #[test]
    fn additive_policy_preserves_inline_hashes_and_report_uri() {
        let html = br#"<html><body><script>window.bootstrap = true;</script></body></html>"#;
        let hashes = inline_script_hashes(html);
        assert_eq!(hashes.len(), 1);
        let additions = AdditiveCspPolicy::new([
            "script-src https://scripts.example.com",
            "img-src https://images.example.com",
        ])
        .expect("valid additions");
        let composed = csp_with_inline_hashes_and_additions(html, &additions)
            .expect("embedded additions compose");
        assert!(composed.contains(&format!(
            "script-src 'self' {} https://scripts.example.com;",
            hashes[0]
        )));
        assert!(composed.contains("img-src 'self' data: https://images.example.com;"));
        assert!(composed.contains("style-src 'self' 'unsafe-inline';"));
        assert!(composed.contains("report-uri /api/v1/csp-report"));
    }

    #[test]
    fn embedded_frame_additions_cannot_replace_none() {
        let additions = AdditiveCspPolicy::new(["frame-src https://apps.example.com"])
            .expect("valid additive directive");
        assert!(matches!(
            csp_with_inline_hashes_and_additions(b"<html></html>", &additions),
            Err(CspError::BaselineNone { .. })
        ));
    }
}
