//! Template and file control plane (spec 04, golden-path slice R2.1).
//!
//! Surfaces (spec 02 route map, flat form):
//!
//! - `POST /api/v1/files`: multipart upload into the content-addressed
//!   `files` store (sha256 de-duplication).
//! - `GET/POST /api/v1/templates`, `GET /api/v1/templates/{id}`: organization
//!   scoped template CRUD (reads hide existence outside the caller's orgs).
//! - `GET/POST /api/v1/templates/{id}/versions`,
//!   `GET /api/v1/templates/{id}/versions/{version_id}`: versions created
//!   from an uploaded archive (or an embedded example) enqueue a
//!   `template_version_import` provisioner job in the same transaction and
//!   notify waiters on `provisioner_job_posted`. The nested tree stays the
//!   listing surface.
//! - `GET /api/v1/versions/{version_id}`: canonical flat version read
//!   (spec 02 route map); same body and authz as the nested GET, since a
//!   version is visible exactly when its template is.
//! - `GET /api/v1/templates/{id}/versions/{version_id}/variables`: classic
//!   import variables and redacted effective values (manage scope required).
//! - `GET /api/v1/templates/{id}/versions/{version_id}/source`: retained text
//!   files from the immutable source archive (manage scope required).
//! - `PUT /api/v1/templates/{id}/versions/active`: active-version switch;
//!   only succeeded, unarchived versions of the template qualify (spec 04
//!   "Version lifecycle").
//! - `GET /api/v1/templates/examples[/{id}[/archive]]`: the embedded starter
//!   templates manifest and downloadable archives.
//! - `GET /api/v1/templates/builder/{bases,modules}`,
//!   `POST /api/v1/templates/builder/compose`: the configuration-gated
//!   template builder catalog and compose preview (module [`builder`]);
//!   composed archives publish through the ordinary upload/import path.
//!
//! Storage goes through [`TemplateStore`]: handlers resolve the handle from
//! an injected `Extension` (unit tests) or `AppState::db` (production).

mod archive;
pub mod builder;
mod control;
mod examples;
mod handlers;
mod job_tags;
mod lifecycle;
pub(crate) mod parameters;
pub(crate) mod resources;
mod sharing;
mod store;

pub use archive::{
    ArchiveFile, MAX_ENTRIES, MAX_README_BYTES, MAX_UNCOMPRESSED_BYTES, MAX_UPLOAD_BYTES,
    MULTIPART_FIELD, ValidatedArchive, build_archive, validate_archive,
};
pub use control::{ControlJobView, CreateDryRunBody};
pub use examples::{DOCKER_LOCAL_ID, ExampleTemplate, examples};
pub use handlers::templates_routes;
pub use lifecycle::SetVersionArchivedRequest;
pub use store::{
    ActivateOutcome, Actor, ClassicVariable, CleanupVersionsOutcome, FileRecord,
    InMemoryTemplateStore, NewTemplate, OrgRecord, SqlTemplateStore, StoreError, TemplateRecord,
    TemplateStore, TemplateStoreHandle, VersionRecord, VersionVariables,
};
