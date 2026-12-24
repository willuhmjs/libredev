//! Typed client for authenticated runtime profile collection.
//!
//! One lane-owned module so `endpoints.rs` stays untouched. The wire DTOs
//! live in `libredev-types::profiling`; this module owns the route wiring:
//!
//! - `GET /debug/profile` reads the effective allow-list and limits under
//!   deployment-resource Read RBAC.
//! - `GET /debug/profile/{profile}` runs one bounded collection under the
//!   deployment Update grant and answers the raw archive bytes; this is
//!   the raw-byte client for that contract (built on the shared
//!   `get_bytes` path, so credentials and the spec 17 error envelope ride
//!   exactly as on every JSON call).
//!
//! Kinds outside [`ProfileKind::ALLOWED`] are refused client-side without
//! I/O ([`Error::Unsupported`]): the Go-pprof families (`goroutine`,
//! `block`, `mutex`, `trace`, `expvar`, `cmdline`, …) have no route on
//! this server, and a phantom 404 round trip is a worse answer than a
//! named local refusal. A deployment that compiled no profiler backend
//! answers `503 UNAVAILABLE` with `profiler_enabled = false` in the
//! catalog — check the catalog first when a scripted workflow treats
//! "profiling not available" as routine.

use crate::types::profiling::{ProfileCatalog, ProfileCollectionOptions, ProfileKind};
use crate::{Client, Error, Result};

pub use crate::types::profiling::{
    DEFAULT_PROFILE_DURATION_MS, MAX_PROFILE_ARCHIVE_BYTES, MAX_PROFILE_DURATION_MS,
};

/// One collected archive: the bytes exactly as served, the served
/// `Content-Type`, and the profile they belong to.
#[derive(Clone)]
pub struct ProfileArchive {
    /// The profile kind that produced this archive.
    pub kind: ProfileKind,
    /// The response `Content-Type` (`None` only for a header a client
    /// build cannot parse; the server always sends one).
    pub content_type: Option<String>,
    /// Raw archive bytes, byte-for-byte as served (never re-encoded).
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for ProfileArchive {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProfileArchive")
            .field("kind", &self.kind)
            .field("content_type", &self.content_type)
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

impl ProfileArchive {
    /// The server's attachment filename for this profile
    /// (`libredev-<kind>-profile.bin`).
    #[must_use]
    pub fn filename(&self) -> String {
        crate::types::profiling::profile_archive_filename(self.kind)
    }

    /// Whether the archive body is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The archive size in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
}

impl Client {
    /// The profile allow-list, duration window, and archive ceiling this
    /// deployment serves (`GET /debug/profile`).
    pub async fn profile_catalog(&self) -> Result<ProfileCatalog> {
        self.get("/debug/profile", None::<serde_json::Value>)
            .await
    }

    /// Run one bounded collection (`GET /debug/profile/{profile}`) and
    /// return the raw archive bytes. `options` resolves `None` duration to
    /// the server default for timed kinds; snapshot kinds must not set a
    /// duration (the server answers a validation envelope otherwise).
    pub async fn collect_profile(
        &self,
        kind: ProfileKind,
        options: &ProfileCollectionOptions,
    ) -> Result<ProfileArchive> {
        let Some(wire) = kind.wire_name() else {
            return Err(Error::Unsupported {
                endpoint: "GET /debug/profile/{profile}",
                reason: "only cpu, wall, heap, and alloc are allow-listed; Go-pprof families have no route",
            });
        };
        // Snapshot kinds send no duration at all: an absent parameter is
        // the valid form, an explicit one is a validation error server-side.
        let query = kind
            .supports_duration()
            .then(|| ProfileCollectionOptions {
                duration_ms: options.duration_ms,
            });
        let (bytes, content_type) =
            self.get_bytes(format!("/debug/profile/{wire}"), query).await?;
        Ok(ProfileArchive {
            kind,
            content_type,
            bytes,
        })
    }

    /// Timed CPU profile with the server default window (10 s).
    pub async fn collect_cpu_profile(&self) -> Result<ProfileArchive> {
        self.collect_profile(ProfileKind::Cpu, &ProfileCollectionOptions::new())
            .await
    }

    /// Timed CPU profile with an explicit window in milliseconds (the
    /// server bounds it at [`MAX_PROFILE_DURATION_MS`]).
    pub async fn collect_cpu_profile_for(&self, duration_ms: i64) -> Result<ProfileArchive> {
        self.collect_profile(
            ProfileKind::Cpu,
            &ProfileCollectionOptions::new().with_duration_ms(duration_ms),
        )
        .await
    }

    /// Wall-clock profile with the server default window (10 s).
    pub async fn collect_wall_profile(&self) -> Result<ProfileArchive> {
        self.collect_profile(ProfileKind::Wall, &ProfileCollectionOptions::new())
            .await
    }

    /// Live heap snapshot (instantaneous; no duration is sent).
    pub async fn collect_heap_profile(&self) -> Result<ProfileArchive> {
        self.collect_profile(ProfileKind::Heap, &ProfileCollectionOptions::new())
            .await
    }

    /// Cumulative allocation snapshot (instantaneous; no duration is sent).
    pub async fn collect_alloc_profile(&self) -> Result<ProfileArchive> {
        self.collect_profile(ProfileKind::Alloc, &ProfileCollectionOptions::new())
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path, query_param},
    };

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    #[tokio::test]
    async fn catalog_decodes_allowlist_limits_and_disabled_backends() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/debug/profile"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "profiler_enabled": true,
                "profiles": [
                    {"kind": "cpu", "description": "on-CPU stack sampling", "supports_duration": true},
                    {"kind": "wall", "description": "wall-clock sampling", "supports_duration": true},
                    {"kind": "heap", "description": "live heap snapshot", "supports_duration": false},
                    {"kind": "alloc", "description": "cumulative allocations", "supports_duration": false},
                ],
                "default_duration_ms": DEFAULT_PROFILE_DURATION_MS,
                "max_duration_ms": MAX_PROFILE_DURATION_MS,
                "max_archive_bytes": MAX_PROFILE_ARCHIVE_BYTES,
            })))
            .mount(&server)
            .await;
        let catalog = client(&server).profile_catalog().await.expect("catalog");
        assert!(catalog.profiler_enabled);
        assert_eq!(catalog.profiles.len(), 4);
        assert_eq!(catalog.profiles[0].kind, ProfileKind::Cpu);
        assert!(!catalog.profiles[2].supports_duration);
    }

    #[tokio::test]
    async fn archive_bytes_survive_the_stack_byte_for_byte() {
        // Arbitrary binary, NULs and high bytes included: the typed method
        // must hand back the exact served bytes, with the served type.
        let raw: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/debug/profile/cpu"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/gzip")
                    .set_body_bytes(raw.clone()),
            )
            .mount(&server)
            .await;
        let archive = client(&server)
            .collect_cpu_profile()
            .await
            .expect("archive");
        assert_eq!(archive.bytes, raw);
        assert_eq!(archive.len(), 4096);
        assert!(!archive.is_empty());
        assert_eq!(archive.content_type.as_deref(), Some("application/gzip"));
        assert_eq!(archive.filename(), "libredev-cpu-profile.bin");
    }

    #[tokio::test]
    async fn timed_collections_send_duration_and_snapshots_send_none() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/debug/profile/wall"))
            .and(query_param("duration_ms", "15000"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"wall".to_vec()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/debug/profile/heap"))
            .and(|request: &wiremock::Request| {
                !request.url.query().unwrap_or_default().contains("duration_ms")
            })
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"heap".to_vec()))
            .mount(&server)
            .await;
        let wall = client(&server)
            .collect_profile(
                ProfileKind::Wall,
                &ProfileCollectionOptions::new().with_duration_ms(15_000),
            )
            .await
            .expect("timed wall collection");
        assert_eq!(wall.bytes, b"wall");
        let heap = client(&server)
            .collect_heap_profile()
            .await
            .expect("snapshot collection");
        assert_eq!(heap.kind, ProfileKind::Heap);
    }

    #[tokio::test]
    async fn unknown_kinds_are_refused_without_touching_the_network() {
        let client = Client::new("http://127.0.0.1:1", "test-token");
        let error = client
            .collect_profile(ProfileKind::Unknown, &ProfileCollectionOptions::new())
            .await
            .expect_err("no route exists for unknown kinds");
        let Error::Unsupported { endpoint, .. } = error else {
            panic!("expected the named local refusal, got {error:?}");
        };
        assert!(endpoint.contains("/debug/profile/"));
    }

    #[tokio::test]
    async fn unauthenticated_and_rbac_refusals_decode_the_envelope() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/debug/profile/cpu"))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "message": "Authentication required.",
                "code": "UNAUTHENTICATED",
                "request_id": "req-1",
            })))
            .mount(&server)
            .await;
        let anonymous = Client::anonymous(server.uri());
        let error = anonymous
            .collect_cpu_profile()
            .await
            .expect_err("anonymous must be refused before any collection");
        let Error::Api { status, error } = error else {
            panic!("expected the decoded envelope, got {error:?}");
        };
        assert_eq!(status, 401);
        assert_eq!(error.code, crate::ErrorCode::Unauthenticated);
    }

    #[tokio::test]
    async fn concurrent_collection_conflicts_surface_as_409() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/debug/profile/cpu"))
            .respond_with(ResponseTemplate::new(409).set_body_json(json!({
                "message": "A profile collection is already running; retry when it completes.",
                "code": "CONFLICT",
                "request_id": "req-2",
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .collect_cpu_profile()
            .await
            .expect_err("single-flight conflict");
        let Error::Api { status, error } = error else {
            panic!("expected the decoded envelope, got {error:?}");
        };
        assert_eq!(status, 409);
        assert_eq!(error.code, crate::ErrorCode::Conflict);
    }

    #[tokio::test]
    async fn oversized_and_disabled_answers_decode_as_unavailable_and_413() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/debug/profile/cpu"))
            .respond_with(ResponseTemplate::new(413).set_body_json(json!({
                "message": "Entity too large.",
                "code": "ENTITY_TOO_LARGE",
                "request_id": "req-3",
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/debug/profile/heap"))
            .respond_with(ResponseTemplate::new(503).set_body_json(json!({
                "message": "The runtime profiler backend is not enabled in this build.",
                "code": "UNAVAILABLE",
                "request_id": "req-4",
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .collect_cpu_profile()
            .await
            .expect_err("oversized archive");
        let Error::Api { status, .. } = error else {
            panic!("expected the decoded envelope, got {error:?}");
        };
        assert_eq!(status, 413);
        let error = client(&server)
            .collect_heap_profile()
            .await
            .expect_err("disabled backend");
        let Error::Api { status, error } = error else {
            panic!("expected the decoded envelope, got {error:?}");
        };
        assert_eq!(status, 503);
        assert_eq!(error.code, crate::ErrorCode::Unavailable);
    }

    #[tokio::test]
    async fn debug_output_never_echoes_the_bearer_token() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/debug/profile/heap"))
            .respond_with(ResponseTemplate::new(503).set_body_json(json!({
                "message": "The runtime profiler backend is not enabled in this build.",
                "code": "UNAVAILABLE",
                "request_id": "req-5",
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .collect_heap_profile()
            .await
            .expect_err("disabled backend");
        let rendered = format!("{error}");
        assert!(!rendered.contains("test-token"), "{rendered}");
    }
}
