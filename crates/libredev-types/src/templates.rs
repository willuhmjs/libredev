//! Template, template version, preset, and prebuild payloads.

use crate::common::UserRef;
use crate::wire_enum;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

wire_enum! {
    /// Prebuild instance lifecycle (decision F4).
    PrebuildInstanceState { Building, Ready, Claimed, Discarded }
}

/// Import-time warnings attached to a template version. SCREAMING_SNAKE wire
/// values, matching Coder (spec 16 section 3.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TemplateVersionWarning {
    /// Workspaces exist on a version being archived/replaced in a way the
    /// operator must acknowledge.
    UnsupportedWorkspaces,
    /// Fallback for newer warning codes.
    #[serde(other)]
    Unknown,
}

/// Template row — the mounted server's `templates::store::TemplateRecord`
/// verbatim, which every template CRUD route (`GET`/`POST`/`PATCH`) returns.
/// Wire notes for callers of the older Coder-shaped DTO:
/// organization selection happens at CREATE time by `organization_name`
/// (the row only carries `organization_id`); `provisioner` is the validated
/// bare string (`terraform` | `echo`, server `PROVISIONERS`); `created_by`
/// is a raw user UUID string (resolve names through the users reads);
/// deprecation state is `deprecated_reason` (empty while current) — there
/// is no `deprecation_message`/`deprecated_at` on the row; and a freshly
/// created template reports `active_version_id: null` until a version is
/// promoted. The server lane rolling out optional `default_ttl_ms` support
/// may start emitting that key on this row; unknown keys are ignored here,
/// so the field is never REQUIRED and today's responses keep decoding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Template {
    pub id: uuid::Uuid,
    pub organization_id: uuid::Uuid,
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub icon: String,
    pub provisioner: String,
    /// Template-wide autostop default in milliseconds. The current server
    /// (`TemplateRecord`) always emits this as a non-null integer; `None`
    /// therefore means the deployment predates the TTL column, NOT
    /// "autostop disabled" (which is `Some(0)` on the wire). Serialized
    /// only when present so round-trips match either deployment.
    /// The OpenAPI schema describes the CURRENT wire (pinned server-side by
    /// the template-lifecycle tests): required, non-null `int64`. The
    /// `value_type`/`required` annotations keep decoding tolerant in Rust
    /// (`Option`, absent or `null` both land as `None`) while the generated
    /// contract stops offering `null` or omission as valid server output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = i64, required))]
    pub default_ttl_ms: Option<i64>,
    /// Autostop-reminder lead in milliseconds (0 = no reminder). The current
    /// server (`TemplateRecord`) always emits this as a non-null integer;
    /// `None` therefore means the deployment predates the reminder column,
    /// NOT "reminder disabled" (which is `Some(0)` on the wire). Tolerant
    /// rollout mirrors `default_ttl_ms` above.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = i64, required))]
    pub autostop_warn_ms: Option<i64>,
    /// Failed-build cleanup grace in milliseconds (`Some(0)` = no automatic
    /// cleanup of failed builds). Tolerant rollout mirrors `default_ttl_ms`:
    /// `None` means the deployment predates the lifecycle-policy columns, NOT
    /// "cleanup disabled" (which is `Some(0)` on the wire). The scheduler
    /// reads this column live, so changes apply to existing workspaces on
    /// the next sweep.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = i64, required))]
    pub failure_ttl_ms: Option<i64>,
    /// Inactivity window in milliseconds before the scheduler dormants a
    /// workspace (`Some(0)` = never dormant). Tolerant rollout mirrors
    /// `default_ttl_ms`; schema default is `Some(0)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = i64, required))]
    pub dormant_after_ms: Option<i64>,
    /// Delay in milliseconds after dormancy before auto-deletion
    /// (`Some(0)` = never auto-delete dormant workspaces). Tolerant rollout
    /// mirrors `default_ttl_ms`; schema default is `Some(0)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = i64, required))]
    pub auto_delete_when_dormant_ms: Option<i64>,
    /// Activity-bump window in milliseconds. The ordinary target is
    /// `now + activity_bump_ms`; if it strictly crosses a future autostart
    /// allowed by the live template, workspace lock, and active-owner rules,
    /// the target becomes `autostart + effective TTL`. Initial deadlines are
    /// capped at `max_deadline_at`; activity updates are capped again at write
    /// time and only move an existing deadline forward. `Some(0)` disables the
    /// bump. Writes accept at most 100 years. Tolerant rollout mirrors
    /// `default_ttl_ms`; schema default is one hour.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = i64, required))]
    pub activity_bump_ms: Option<i64>,
    /// Whether workspace users may cancel running jobs of workspaces built
    /// from this template. `None` means the deployment predates the column;
    /// the pre-column behavior was unrestricted, so callers treat absence as
    /// the schema default (`true`), never as a restriction. With `Some(false)`,
    /// ONLY a caller who passes the normal authorization ceiling AND has the
    /// deployment owner role overrides the restriction on a running job.
    /// Workspace ownership alone does NOT override it. Pending-job cancellation
    /// remains exempt from this flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = bool, required))]
    pub allow_user_cancel_jobs: Option<bool>,
    /// Whether workspaces built from this template refuse non-browser
    /// connections (raw SSH tunnel, TCP port forward, terminal tickets
    /// minted with a non-session credential, desktop SSH transports).
    /// `None` means the deployment predates the column; the pre-column
    /// behavior allowed every connection path, so callers treat absence as
    /// the schema default (`false`), never as a restriction. `Some(true)`
    /// refuses non-browser connections for this template's workspaces on
    /// top of the deployment-wide `browser_only` configuration; browser
    /// dashboard traffic is unaffected either way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = bool, required))]
    pub browser_only: Option<bool>,
    pub active_version_id: Option<uuid::Uuid>,
    pub created_by: uuid::Uuid,
    pub deprecated_reason: String,
    /// Whether the organization allowed renaming this template; lifecycle
    /// PATCH only changes `name` while set.
    pub allow_renames: bool,
    #[serde(default)]
    pub max_port_share_level: crate::apps::PortShareLevel,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// `GET /templates` envelope: the unpaginated visible catalog plus its
/// count. The mounted handler answers `{items, total}` — no cursor page,
/// no bare array — and an empty catalog is `{"items": [], "total": 0}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateList {
    pub items: Vec<Template>,
    pub total: usize,
}

/// `POST /templates`. Mirrors the mounted handler's strict local body
/// (`CreateTemplateBody`, `deny_unknown_fields`): organization selection is
/// by NAME (the resolved organization's id never appears on the create
/// wire), `provisioner` defaults server-side to `terraform`, and every
/// absent optional key takes its default — so they are only serialized
/// when set. `default_ttl_ms` is serialized only when supplied: the server
/// lane adding optional TTL support to this local body accepts it, and
/// senders that never set it stay compatible with deployments without the
/// addition (the strict body rejects unknown keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateTemplateRequest {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provisioner: Option<String>,
    /// Maximum delegated port-sharing level. The database spelling is
    /// `max_port_sharing_level`; the API keeps the established name.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "max_port_sharing_level"
    )]
    pub max_port_share_level: Option<crate::apps::PortShareLevel>,
    /// Default autostop TTL in milliseconds (0 = disabled; maximum 100 years).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_ttl_ms: Option<i64>,
    /// Autostop-reminder lead in milliseconds (0 = no reminder; maximum 100
    /// years). Same optional-on-the-wire rollout as `default_ttl_ms` above.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autostop_warn_ms: Option<i64>,
    /// Failed-build cleanup grace in milliseconds (0 = never clean up failed
    /// builds; maximum 100 years). Serialized only when supplied; the server
    /// keeps the schema default (0) when the key is absent, rejects negative
    /// and excessive values, and treats zero as the explicit disabled value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_ttl_ms: Option<i64>,
    /// Inactivity window before dormancy in milliseconds (0 = never dormant;
    /// maximum 100 years; schema default 0). Same three-state rollout as
    /// `default_ttl_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dormant_after_ms: Option<i64>,
    /// Delay after dormancy before auto-deletion in milliseconds (0 = never
    /// auto-delete; maximum 100 years; schema default 0). Same three-state
    /// rollout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_delete_when_dormant_ms: Option<i64>,
    /// Activity-bump window in milliseconds (0 = activity never extends the
    /// autostop deadline; maximum 100 years; schema default one hour). The
    /// ordinary `now + bump` target uses `autostart + effective TTL` only on a
    /// strict crossing of a future allowed autostart; existing deadlines move
    /// forward only and remain max-deadline capped. Same three-state rollout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_bump_ms: Option<i64>,
    /// Whether workspace users may cancel running jobs. Absent keeps the
    /// schema default (`true`). With `false`, ONLY the deployment owner role
    /// overrides the running-job restriction after the normal authorization
    /// ceiling; workspace ownership alone does NOT override it. Pending-job
    /// cancellation remains exempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_user_cancel_jobs: Option<bool>,
    /// Whether workspaces built from this template refuse non-browser
    /// connections. Absent keeps the schema default (`false`: all connection
    /// paths allowed, subject to RBAC); `true` refuses raw SSH, TCP port
    /// forwarding, non-session terminal tickets, and desktop SSH transports
    /// for this template's workspaces. Browser dashboard traffic is
    /// unaffected; the deployment-wide `browser_only` configuration stacks
    /// on top regardless of this key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_only: Option<bool>,
}

/// `PATCH /templates/{id}` merge document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateTemplateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// Default autostop TTL in milliseconds (0 = disabled; maximum 100 years).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_ttl_ms: Option<i64>,
    /// Autostop-reminder lead in milliseconds (0 disables the reminder;
    /// maximum 100 years).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autostop_warn_ms: Option<i64>,
    /// Failed-build cleanup grace in milliseconds (maximum 100 years). Merge
    /// semantics: absent (or null) keeps the stored value; zero explicitly
    /// disables cleanup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_ttl_ms: Option<i64>,
    /// Inactivity window before dormancy in milliseconds (maximum 100 years);
    /// zero explicitly disables dormancy. Absent keeps the stored value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dormant_after_ms: Option<i64>,
    /// Delay after dormancy before auto-deletion in milliseconds (maximum 100
    /// years); zero explicitly stops auto-deletion. Absent keeps the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_delete_when_dormant_ms: Option<i64>,
    /// Activity-bump window in milliseconds (maximum 100 years); zero
    /// explicitly disables the bump. The ordinary `now + bump` target becomes
    /// `autostart + effective TTL` only on a strict crossing of a future
    /// allowed autostart. Existing deadlines move forward only and remain
    /// max-deadline capped. Absent keeps the stored value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_bump_ms: Option<i64>,
    /// With `false`, ONLY the deployment owner role overrides the running-job
    /// restriction after the normal authorization ceiling; workspace ownership
    /// alone does NOT override it. Pending-job cancellation remains exempt.
    /// `true` restores ordinary cancellation. Absent keeps the stored value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_user_cancel_jobs: Option<bool>,
    /// `true` makes this template's workspaces refuse non-browser
    /// connections (raw SSH, TCP port forwarding, non-session terminal
    /// tickets, desktop SSH transports); `false` restores them. Merge
    /// semantics: absent keeps the stored value. Saved values apply to
    /// EXISTING workspaces at their next connection attempt — the boundary
    /// reads the template row live.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_only: Option<bool>,
    /// Non-empty message marks the template deprecated; empty clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deprecation_message: Option<String>,
    /// Intentionally removed from the OpenAPI WRITE contract
    /// (`schema(ignore)`): this deployment has no build-time
    /// active-version enforcement, so advertising an enforced mode would
    /// contradict the handlers. The mounted lifecycle PATCH keeps decoding
    /// this key purely to answer an explicit `VALIDATION_FAILED` 400
    /// naming the field (never a silent accept), pinned by
    /// `require_active_version_is_an_explicit_unsupported_field` in
    /// `templates_lifecycle_pg`.
    #[cfg_attr(feature = "utoipa", schema(ignore))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_active_version: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_renames: Option<bool>,
    /// Maximum delegated port-sharing level. Accept the database spelling as
    /// an input alias for older administrative clients. The write schema is
    /// the CLOSED four-value set the lifecycle handler validates (see
    /// [`port_share_level_write_schema`]); the response-side
    /// `AppSharingLevel` schema keeps the tolerant `unknown` fallback
    /// separately for decode compatibility.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "max_port_sharing_level"
    )]
    #[cfg_attr(
        feature = "utoipa",
        schema(schema_with = crate::templates::port_share_level_write_schema)
    )]
    pub max_port_share_level: Option<crate::apps::PortShareLevel>,
}

/// Closed `max_port_share_level` WRITE schema for
/// [`UpdateTemplateRequest`]: exactly the four levels the mounted handler
/// validates (`owner`, `authenticated`, `organization`, `public`); the
/// SDK-decode-only `unknown` fallback is a `VALIDATION_FAILED` 400 on the
/// write side. `null` stays accepted as the "leave unchanged" spelling the
/// tolerant decoder already maps to `None`.
#[cfg(feature = "utoipa")]
fn port_share_level_write_schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
    use utoipa::openapi::schema::{ObjectBuilder, OneOfBuilder, Type};
    OneOfBuilder::new()
        .item(
            ObjectBuilder::new()
                .schema_type(Type::String)
                .description(Some(
                    "Closed write-side sharing set; the decode-only `unknown` fallback is rejected.",
                ))
                .enum_values(Some(["owner", "authenticated", "organization", "public"])),
        )
        .item(ObjectBuilder::new().schema_type(Type::Null))
        .into()
}

/// Template version — the mounted `templates::store::VersionRecord`
/// verbatim, returned by version create (`201`), both GETs, and the
/// archive PATCH. Import state rides along as `job_status` (the import
/// job's `provisioner_jobs.status` text: `pending`, `running`,
/// `canceling`, `succeeded`, `canceled`, `failed`, or `unknown` — a bare
/// string so newer statuses never break decoding); there is NO embedded
/// `Job`, `created_by` author, `warnings`, or `matched_provisioners` on
/// this row. `workspace_count` counts live workspaces pinned to the
/// version (prebuild instances excluded), which archive surfaces use to
/// explain blast radius.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateVersion {
    pub id: uuid::Uuid,
    pub template_id: uuid::Uuid,
    pub organization_id: uuid::Uuid,
    pub name: String,
    pub message: String,
    pub readme: String,
    /// Content-addressed source archive row; null only for legacy rows
    /// predating durable source links.
    #[serde(default)]
    pub source_file_id: Option<uuid::Uuid>,
    pub import_job_id: uuid::Uuid,
    pub archived: bool,
    pub job_status: String,
    pub workspace_count: usize,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// `GET /templates/{template_id}/versions` envelope: unpaginated versions
/// newest-first plus count — `{items, total}`, never a cursor page or
/// bare array; a template without versions is `{"items": [], "total": 0}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateVersionList {
    pub items: Vec<TemplateVersion>,
    pub total: usize,
}

/// Version parameter: the public shape is JSON Schema only (spec 26 P6);
/// display metadata (widget, options, icons, validation) lives under
/// `schema["x-libredev"]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateVersionParameter {
    pub name: String,
    pub schema: Value,
}

/// Classic Terraform variable row
/// (`GET /templates/{template_id}/versions/{version_id}/variables`, the
/// server's `VariableResponse`). The server already redacts sensitive rows
/// on the wire: `value`/`default_value` come back as the literal
/// `*redacted*` when `sensitive`, and `has_value` reveals only whether a
/// real value exists behind the redaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateVariable {
    pub name: String,
    pub description: String,
    /// Terraform variable type (`string`, `bool`, `number`, ...); wire key
    /// is `type`.
    #[serde(rename = "type")]
    pub variable_type: String,
    pub value: String,
    pub default_value: String,
    pub required: bool,
    pub sensitive: bool,
    pub has_value: bool,
}

/// One retained file inside a version source archive (the `source`
/// endpoint's `SourceFileResponse`). Content is UTF-8 by construction: the
/// server answers 409 for non-text files rather than emitting a binary
/// variant, so there is no bytes case on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateVersionSourceFile {
    pub path: String,
    pub content: String,
}

/// `GET /templates/{template_id}/versions/{version_id}/source`: the
/// retained files of a version's content-addressed source archive.
/// `source_file_id` is the version row's archive id; versions whose row has
/// no stored source answer 404, so the id is never null on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateVersionSource {
    pub version_id: uuid::Uuid,
    pub source_file_id: uuid::Uuid,
    pub files: Vec<TemplateVersionSourceFile>,
}

/// Receipt of `POST /files` (multipart field `file`): the content-addressed
/// store row for an uploaded archive. A first insert answers `201 Created`
/// and an identical byte re-upload answers `200 OK`; both bodies are this
/// `{id, hash}`. The id feeds
/// [`CreateTemplateVersionRequest::file_id`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateFileUpload {
    pub id: uuid::Uuid,
    /// Content hash of the stored bytes (the deduplication key).
    pub hash: String,
}

/// Effective name/value pair for one build parameter.
///
/// This public request/type shape has no server-verified sensitivity bit, so
/// its Debug implementation conservatively redacts every value.  Sensitivity
/// is attached later by the server-side version-schema resolver.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct BuildParameter {
    pub name: String,
    pub value: String,
}

impl std::fmt::Debug for BuildParameter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BuildParameter")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// External-auth requirement surfaced by a template version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExternalAuth {
    pub id: uuid::Uuid,
    pub kind: String,
    pub display_name: String,
    pub display_icon: String,
    pub authenticate_url: String,
    pub authenticated: bool,
    pub optional: bool,
}

/// Parameter preset for a version (decision F4). `default_values` maps the
/// `template_preset_parameters` rows directly: the table stores only
/// `name`/`value`, so every `BuildParameter` field is backed by a column.
/// `updated_at` mirrors `created_at`: baseline DDL gives `template_presets`
/// a `created_at` only, and preset rows are created immutable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplatePreset {
    pub id: uuid::Uuid,
    pub template_version_id: uuid::Uuid,
    pub name: String,
    pub description: String,
    pub icon: String,
    pub is_default: bool,
    pub default_values: Vec<BuildParameter>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// `POST /templates/{template_id}/versions`: start an import from an
/// uploaded file row or an embedded example. Mirrors the mounted strict
/// `CreateVersionBody` (`deny_unknown_fields`): the source is exactly one
/// of `file_id`/`example_id` (the server validates the either-or), every
/// optional key is only serialized when set, and `variable_values` keeps
/// the original `parameter_values` deserialization alias. Ids are UUIDs
/// here and plain id strings on the wire. The mounted parser is
/// `deny_unknown_fields`; the surface generator renders the matching
/// `additionalProperties: false` on this write schema (utoipa 6 cannot
/// emit it at struct level), while response DTOs stay tolerant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateTemplateVersionRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_id: Option<uuid::Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub example_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Classic Terraform variable values for the import.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        alias = "parameter_values"
    )]
    pub variable_values: BTreeMap<String, String>,
    /// Copy explicit classic values from this same-template version before
    /// applying `variable_values` (keeps sensitive values server-side).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherit_variables_from_version_id: Option<uuid::Uuid>,
    /// Provisioner routing tags for the import job. Omitted means inherit:
    /// the server copies the template's active-version import job tags and
    /// falls back to the organization default (`scope=organization`,
    /// `owner=""`) when the template has no active version. An explicit map
    /// — including an empty one — overrides inheritance. The server always
    /// re-pins the reserved `scope`/`owner` keys to the authenticated
    /// submitter and refuses a submitted `owner` that names someone else,
    /// so the wire never carries a trusted owner claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provisioner_tags: Option<BTreeMap<String, String>>,
}

/// `POST /versions/{version_id}/dry-run` body, mirroring the mounted strict
/// `CreateDryRunBody`. Empty override collections are omitted. The
/// `user_variable_values` alias is accepted only with LibreDev's map shape;
/// Coder's `[]VariableValue` representation is intentionally not emulated.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateTemplateVersionDryRunRequest {
    pub workspace_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rich_parameter_values: Vec<BuildParameter>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        alias = "user_variable_values"
    )]
    pub variable_values: BTreeMap<String, String>,
    /// Provisioner routing tags for the dry-run job. Omitted means inherit:
    /// the server copies the target version's import job tags (the same set
    /// a dry run inherits today). An explicit map — including an empty one —
    /// overrides inheritance. As on the import body, the server re-pins the
    /// reserved `scope`/`owner` keys to the authenticated submitter and
    /// refuses a submitted `owner` naming somebody else. Tags are routing
    /// metadata, not secrets: they are readable on the dry-run job itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provisioner_tags: Option<BTreeMap<String, String>>,
}

impl std::fmt::Debug for CreateTemplateVersionDryRunRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CreateTemplateVersionDryRunRequest")
            .field("workspace_name", &self.workspace_name)
            .field("rich_parameter_values", &"<redacted>")
            .field("variable_values", &"<redacted>")
            .field("provisioner_tags", &self.provisioner_tags)
            .finish()
    }
}

/// The mounted `templates::control::ControlJobView`, returned by dry-run
/// create (`201`), get, and either cancellation verb (`200`). This is a
/// deliberately smaller projection than Coder's full `ProvisionerJob`; queue
/// position, input payload, source file, and worker inventory are not part of
/// this route's wire contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateDryRunJob {
    pub id: uuid::Uuid,
    pub template_version_id: uuid::Uuid,
    pub initiator_id: uuid::Uuid,
    pub status: crate::jobs::JobStatus,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub completed_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub canceled_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// One embedded starter returned by `GET /templates/examples` and
/// `GET /templates/examples/{example_id}`. LibreDev's manifest includes the
/// repository `path`; unlike Coder's example DTO it has no `url` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateExample {
    pub id: String,
    pub name: String,
    pub description: String,
    pub icon: String,
    pub tags: Vec<String>,
    pub path: String,
    pub markdown: String,
}

/// `GET /templates/examples` envelope. Coder's SDK decodes a bare array, but
/// the mounted LibreDev handler answers `{examples, total}` (including an
/// explicit empty array and zero count).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateExampleList {
    pub examples: Vec<TemplateExample>,
    pub total: usize,
}

/// Prebuild pool config for one preset (decision F4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PrebuildPool {
    pub id: uuid::Uuid,
    pub template_id: uuid::Uuid,
    pub preset_id: uuid::Uuid,
    pub min_ready: i32,
    pub max_ready: i32,
    #[serde(default)]
    pub schedule_cron: Option<String>,
    /// IANA zone the schedule is evaluated in (UTC today; stored for the
    /// day a timezone database joins the tree).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_timezone: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// `PUT /templates/{id}/prebuild-pools` body (upsert per preset).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpsertPrebuildPool {
    pub preset_id: uuid::Uuid,
    pub min_ready: i32,
    pub max_ready: i32,
    #[serde(default)]
    pub schedule_cron: Option<String>,
    /// Optional IANA zone for `schedule_cron` (defaults to UTC server-side).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_timezone: Option<String>,
}

/// Reconciler health view of one pool (`GET /templates/{id}/prebuild-pools/status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PrebuildPoolStatus {
    pub pool_id: uuid::Uuid,
    pub preset_id: uuid::Uuid,
    pub preset_name: String,
    /// `healthy | backoff | hard_limited | validation_failed`.
    pub status: String,
    pub failure_count: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Constant the server enforces before freezing the pool.
    pub hard_failure_limit: i32,
    pub desired_instances: i32,
    /// Whether the schedule window currently covers the request time.
    pub in_window: bool,
    pub ready_count: i64,
    pub building_count: i64,
    pub claimed_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// One prebuilt workspace instance in a pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PrebuildInstance {
    pub id: uuid::Uuid,
    pub pool_id: uuid::Uuid,
    pub workspace_id: uuid::Uuid,
    pub state: PrebuildInstanceState,
    #[serde(default)]
    pub claimed_by: Option<UserRef>,
    #[serde(default)]
    pub claimed_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Wire view of the durable deployment-wide reconciliation pause.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ReconciliationView {
    pub reconciliation_paused: bool,
}

/// Required body for `PUT /prebuilds/reconciliation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ReconciliationRequest {
    pub paused: bool,
}

/// Wire view returned after stamping a preset's invalidation instant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PresetInvalidationView {
    pub preset_id: uuid::Uuid,
    pub invalidated_at: chrono::DateTime<chrono::Utc>,
}

#[cfg(test)]
mod tests {
    use super::{
        BuildParameter, CreateTemplateRequest, CreateTemplateVersionRequest, Template,
        TemplateList, TemplateVersion, TemplateVersionList, UpdateTemplateRequest,
    };
    use serde_json::{Value, json};
    use std::collections::BTreeMap;

    /// Exactly the mounted `templates::store::TemplateRecord` serialization.
    fn record(active: bool, provisioner: &str) -> Value {
        json!({
            "id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "organization_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "name": "docker",
            "display_name": "Docker",
            "description": "Container workspaces",
            "icon": "",
            "provisioner": provisioner,
            "active_version_id": active
                .then(|| "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55".to_owned()),
            "created_by": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "deprecated_reason": "",
            "allow_renames": false,
            "max_port_share_level": "organization",
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z"
        })
    }

    #[test]
    fn template_row_decodes_the_mounted_record_both_active_states() {
        let fresh: Template = serde_json::from_value(record(false, "terraform")).expect("decode");
        assert!(
            fresh.active_version_id.is_none(),
            "a new template has no active version"
        );
        assert_eq!(fresh.provisioner, "terraform");
        assert!(fresh.deprecated_reason.is_empty());
        assert_eq!(
            fresh.created_by.to_string(),
            "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55"
        );
        assert_eq!(
            fresh.max_port_share_level,
            crate::apps::PortShareLevel::Organization
        );
        // Server PROVISIONERS includes `echo`; the row is a bare string.
        let echo: Template = serde_json::from_value(record(true, "echo")).expect("decode");
        assert_eq!(echo.provisioner, "echo");
        assert!(echo.active_version_id.is_some());
    }

    #[test]
    fn template_row_tolerates_the_rollout_ttl_key_and_deprecation_text() {
        let mut row = record(true, "terraform");
        row["deprecated_reason"] = json!("superseded by docker-v2");
        row["default_ttl_ms"] = json!(3_600_000i64);
        let template: Template = serde_json::from_value(row).expect("decode");
        assert_eq!(template.deprecated_reason, "superseded by docker-v2");
        assert_eq!(template.default_ttl_ms, Some(3_600_000));
    }

    #[test]
    fn template_ttl_decodes_present_absent_and_round_trips() {
        // Current deployments (landed TTL lane) always emit the key as a
        // non-null integer; it must survive a decode/serialize round trip.
        let mut row = record(true, "terraform");
        row["default_ttl_ms"] = json!(604_800_000i64);
        let template: Template = serde_json::from_value(row).expect("decode");
        assert_eq!(template.default_ttl_ms, Some(604_800_000));
        assert_eq!(
            serde_json::to_value(&template).expect("serialize")["default_ttl_ms"],
            json!(604_800_000i64)
        );
        // A pre-TTL deployment row must decode as None — never 0, which on
        // the wire is a real fact ("autostop disabled") — and re-serialize
        // without the key.
        let old: Template = serde_json::from_value(record(false, "terraform")).expect("decode");
        assert_eq!(old.default_ttl_ms, None);
        assert!(
            serde_json::to_value(&old)
                .expect("serialize")
                .get("default_ttl_ms")
                .is_none(),
            "absent TTL must not materialize as null or 0"
        );
        // Zero is a wire value, not an absence marker.
        let mut row = record(true, "terraform");
        row["default_ttl_ms"] = json!(0i64);
        let disabled: Template = serde_json::from_value(row).expect("decode");
        assert_eq!(disabled.default_ttl_ms, Some(0));
        // An explicit `null` from an in-flight older deployment decodes as
        // absence too — tolerant in Rust even though the OpenAPI response
        // schema now promises required non-null.
        let mut row = record(true, "terraform");
        row["default_ttl_ms"] = json!(null);
        let legacy: Template = serde_json::from_value(row).expect("decode null TTL");
        assert_eq!(legacy.default_ttl_ms, None);
        assert_ne!(
            legacy.default_ttl_ms,
            Some(0),
            "null absence must never collapse into 'autostop disabled'"
        );
    }

    #[test]
    fn policy_row_fields_keep_absent_null_and_zero_apart() {
        // Current deployments emit all five policy keys as non-null values;
        // they must survive a round trip exactly, zero included — zero is a
        // real fact ("disabled"), never an absence marker.
        let mut row = record(true, "terraform");
        row["failure_ttl_ms"] = json!(86_400_000i64);
        row["dormant_after_ms"] = json!(0i64);
        row["auto_delete_when_dormant_ms"] = json!(604_800_000i64);
        row["activity_bump_ms"] = json!(3_600_000i64);
        row["allow_user_cancel_jobs"] = json!(false);
        let template: Template = serde_json::from_value(row).expect("decode");
        assert_eq!(template.failure_ttl_ms, Some(86_400_000));
        assert_eq!(template.dormant_after_ms, Some(0));
        assert_eq!(template.auto_delete_when_dormant_ms, Some(604_800_000));
        assert_eq!(template.activity_bump_ms, Some(3_600_000));
        assert_eq!(template.allow_user_cancel_jobs, Some(false));
        let encoded = serde_json::to_value(&template).expect("serialize");
        assert_eq!(encoded["failure_ttl_ms"], json!(86_400_000i64));
        assert_eq!(encoded["dormant_after_ms"], json!(0i64));
        assert_eq!(encoded["allow_user_cancel_jobs"], json!(false));

        // A pre-policy deployment row decodes every key as None — never 0,
        // never false — and re-serializes without the keys.
        let old: Template = serde_json::from_value(record(false, "terraform")).expect("decode");
        assert_eq!(old.failure_ttl_ms, None);
        assert_eq!(old.dormant_after_ms, None);
        assert_eq!(old.auto_delete_when_dormant_ms, None);
        assert_eq!(old.activity_bump_ms, None);
        assert_eq!(
            old.allow_user_cancel_jobs, None,
            "absence is unknown, not 'cancellation restricted'"
        );
        let encoded = serde_json::to_value(&old).expect("serialize");
        for key in [
            "failure_ttl_ms",
            "dormant_after_ms",
            "auto_delete_when_dormant_ms",
            "activity_bump_ms",
            "allow_user_cancel_jobs",
        ] {
            assert!(
                encoded.get(key).is_none(),
                "absent policy key {key} must not materialize"
            );
        }

        // An explicit null from an in-flight deployment decodes as absence.
        let mut row = record(true, "terraform");
        row["allow_user_cancel_jobs"] = json!(null);
        row["activity_bump_ms"] = json!(null);
        let legacy: Template = serde_json::from_value(row).expect("decode nulls");
        assert_eq!(legacy.allow_user_cancel_jobs, None);
        assert_eq!(legacy.activity_bump_ms, None);
    }

    #[test]
    fn policy_update_patch_keeps_sparse_keys_apart() {
        // An empty patch serializes to exactly `{}` — the server refuses an
        // all-absent merge document, so the SDK must never invent keys.
        let empty = UpdateTemplateRequest::default();
        assert_eq!(serde_json::to_value(&empty).expect("serialize"), json!({}));

        // A sparse patch carries only the changed key; zero rides explicitly
        // as the disabled value, distinct from the omitted keys.
        let sparse = UpdateTemplateRequest {
            dormant_after_ms: Some(0),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&sparse).expect("serialize"),
            json!({"dormant_after_ms": 0})
        );

        // Explicit nulls decode as "leave unchanged" (absent on the way out).
        let decoded: UpdateTemplateRequest = serde_json::from_value(json!({
            "failure_ttl_ms": null,
            "allow_user_cancel_jobs": null,
        }))
        .expect("decode nulls");
        assert_eq!(decoded.failure_ttl_ms, None);
        assert_eq!(decoded.allow_user_cancel_jobs, None);
        assert_eq!(
            serde_json::to_value(&decoded).expect("serialize"),
            json!({}),
            "sparse nulls must not be reserialized as writes"
        );

        // Full round trip of a policy patch.
        let full = UpdateTemplateRequest {
            failure_ttl_ms: Some(1),
            dormant_after_ms: Some(2),
            auto_delete_when_dormant_ms: Some(3),
            activity_bump_ms: Some(4),
            allow_user_cancel_jobs: Some(true),
            browser_only: Some(false),
            ..Default::default()
        };
        let encoded = serde_json::to_value(&full).expect("serialize");
        assert_eq!(
            encoded,
            json!({
                "failure_ttl_ms": 1,
                "dormant_after_ms": 2,
                "auto_delete_when_dormant_ms": 3,
                "activity_bump_ms": 4,
                "allow_user_cancel_jobs": true,
                "browser_only": false,
            })
        );
        assert_eq!(
            serde_json::from_value::<UpdateTemplateRequest>(encoded).expect("round trip"),
            full
        );
    }

    #[test]
    fn policy_milliseconds_beyond_i64_are_rejected_at_decode() {
        // i64 overflow is refused by the decoder before any server validation
        // runs, on both the response row and the write patch.
        let overflow = 9_223_372_036_854_775_808i128; // i64::MAX + 1
        let mut row = record(true, "terraform");
        row["dormant_after_ms"] = json!(overflow);
        assert!(serde_json::from_value::<Template>(row).is_err());
        assert!(
            serde_json::from_value::<UpdateTemplateRequest>(
                json!({"failure_ttl_ms": overflow})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<CreateTemplateRequest>(
                json!({"name": "docker", "activity_bump_ms": overflow})
            )
            .is_err()
        );
    }

    #[test]
    fn require_active_version_decodes_for_the_explicit_refusal() {
        // The OpenAPI write contract hides this field
        // (`schema(ignore)`): the deployment enforces no active-version
        // mode. The DTO still decodes it so the lifecycle PATCH can
        // answer an explicit VALIDATION_FAILED 400 naming the field
        // instead of silently accepting an unsupported mode, and the
        // never-serialize attribute keeps it off outgoing bodies.
        let request: UpdateTemplateRequest =
            serde_json::from_value(json!({"require_active_version": true})).expect("decode");
        assert_eq!(request.require_active_version, Some(true));
        // A request built through the SDK never carries the hidden field,
        // so outgoing bodies stay exactly the advertised contract.
        let clean = UpdateTemplateRequest {
            description: Some("docker".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&clean).expect("serialize"),
            json!({"description": "docker"})
        );
    }

    #[test]
    fn create_request_matches_the_strict_local_body_exactly() {
        // The mounted CreateTemplateBody has deny_unknown_fields: absent
        // optionals must be omitted, and `default_ttl_ms` only rides along
        // when the caller supplies it.
        let minimal = CreateTemplateRequest {
            name: "docker".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&minimal).expect("serialize"),
            json!({"name": "docker"})
        );
        let full = CreateTemplateRequest {
            name: "docker".to_owned(),
            organization_name: Some("acme".to_owned()),
            display_name: Some("Docker".to_owned()),
            description: Some("Container workspaces".to_owned()),
            icon: Some("/icon/docker.svg".to_owned()),
            provisioner: Some("terraform".to_owned()),
            max_port_share_level: Some(crate::apps::PortShareLevel::Owner),
            default_ttl_ms: Some(3_600_000),
            autostop_warn_ms: Some(600_000),
            failure_ttl_ms: Some(86_400_000),
            dormant_after_ms: Some(0),
            auto_delete_when_dormant_ms: Some(604_800_000),
            activity_bump_ms: Some(3_600_000),
            allow_user_cancel_jobs: Some(false),
            browser_only: Some(true),
        };
        let encoded = serde_json::to_value(&full).expect("serialize");
        assert_eq!(
            encoded,
            json!({
                "name": "docker",
                "organization_name": "acme",
                "display_name": "Docker",
                "description": "Container workspaces",
                "icon": "/icon/docker.svg",
                "provisioner": "terraform",
                "max_port_share_level": "owner",
                "default_ttl_ms": 3_600_000,
                "autostop_warn_ms": 600_000,
                "failure_ttl_ms": 86_400_000,
                "dormant_after_ms": 0,
                "auto_delete_when_dormant_ms": 604_800_000,
                "activity_bump_ms": 3_600_000,
                "allow_user_cancel_jobs": false,
                "browser_only": true
            })
        );
        let decoded: CreateTemplateRequest = serde_json::from_value(encoded).expect("deserialize");
        assert_eq!(decoded, full);
    }

    #[test]
    fn browser_only_is_tolerantly_optional_on_row_and_patch() {
        // Absent on a pre-column row (the fixture above never carries the
        // key): None, never a restriction.
        let legacy: Template = serde_json::from_value(record(true, "terraform")).expect("decode legacy row");
        assert_eq!(legacy.browser_only, None);
        // Present round-trips exactly, and `false` is a real value that
        // serializes (the skip is only for absence).
        let mut row = record(true, "terraform");
        row["browser_only"] = json!(true);
        let locked: Template = serde_json::from_value(row).expect("decode locked row");
        assert_eq!(locked.browser_only, Some(true));
        assert_eq!(
            serde_json::to_value(&locked).expect("serialize")["browser_only"],
            json!(true)
        );
        // A sparse patch carries ONLY the browser-only key: a settings save
        // that just toggles the checkbox never resends other policy fields.
        let sparse = UpdateTemplateRequest {
            browser_only: Some(true),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&sparse).expect("serialize"),
            json!({"browser_only": true})
        );
        // Explicit null decodes as "leave unchanged".
        let decoded: UpdateTemplateRequest =
            serde_json::from_value(json!({"browser_only": null})).expect("decode null");
        assert_eq!(decoded.browser_only, None);
        assert_eq!(
            serde_json::to_value(&decoded).expect("serialize"),
            json!({})
        );
    }

    #[test]
    fn list_envelope_is_the_unpaginated_items_plus_total() {
        let template: Template = serde_json::from_value(record(true, "terraform")).expect("decode");
        let list: TemplateList = serde_json::from_value(json!({
            "items": [template.clone()], "total": 1
        }))
        .expect("decode");
        assert_eq!(list.items, [template]);
        assert_eq!(list.total, 1);
        let empty: TemplateList =
            serde_json::from_value(json!({"items": [], "total": 0})).expect("empty envelope");
        assert!(empty.items.is_empty());
    }

    /// Exactly the mounted `templates::store::VersionRecord` serialization.
    fn version_record(source_file: bool) -> Value {
        json!({
            "id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "template_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "organization_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "name": "v2",
            "message": "bump images",
            "readme": "# Docker",
            "source_file_id": source_file
                .then(|| "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55".to_owned()),
            "import_job_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "archived": false,
            "job_status": "succeeded",
            "workspace_count": 3,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z"
        })
    }

    #[test]
    fn version_row_decodes_the_mounted_record_with_job_status_and_counts() {
        let version: TemplateVersion =
            serde_json::from_value(version_record(true)).expect("decode");
        assert_eq!(version.job_status, "succeeded");
        assert_eq!(version.workspace_count, 3);
        assert!(version.source_file_id.is_some());
        assert!(!version.archived);
        // A legacy row without a durable source link (and a fresh import
        // still running) decodes the same way.
        let mut row = version_record(false);
        row["job_status"] = json!("running");
        let version: TemplateVersion = serde_json::from_value(row).expect("decode");
        assert!(version.source_file_id.is_none());
        assert_eq!(version.job_status, "running");
    }

    #[test]
    fn version_list_envelope_is_items_plus_total_including_empty() {
        let version: TemplateVersion =
            serde_json::from_value(version_record(true)).expect("decode");
        let list: TemplateVersionList = serde_json::from_value(json!({
            "items": [version.clone()], "total": 1
        }))
        .expect("decode");
        assert_eq!(list.items, [version]);
        let empty: TemplateVersionList =
            serde_json::from_value(json!({"items": [], "total": 0})).expect("empty");
        assert_eq!(empty.total, 0);
    }

    #[test]
    fn create_version_request_matches_the_strict_import_body() {
        // The mounted CreateVersionBody is deny_unknown_fields; the file
        // path, the example path, and the value-carrying fields each
        // serialize exactly their accepted keys.
        let from_file = CreateTemplateVersionRequest {
            file_id: Some(
                "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55"
                    .parse()
                    .expect("uuid"),
            ),
            name: Some("v2".to_owned()),
            message: Some("bump images".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&from_file).expect("serialize"),
            json!({
                "file_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
                "name": "v2",
                "message": "bump images"
            })
        );
        let from_example = CreateTemplateVersionRequest {
            example_id: Some("docker".to_owned()),
            variable_values: [("REGION".to_owned(), "eu".to_owned())]
                .into_iter()
                .collect(),
            inherit_variables_from_version_id: Some(
                "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55"
                    .parse()
                    .expect("uuid"),
            ),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&from_example).expect("serialize"),
            json!({
                "example_id": "docker",
                "variable_values": {"REGION": "eu"},
                "inherit_variables_from_version_id":
                    "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55"
            })
        );
        // The legacy alias round-trips exactly like the server's body.
        let aliased: CreateTemplateVersionRequest = serde_json::from_value(json!({
            "file_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "parameter_values": {"REGION": "eu"}
        }))
        .expect("alias decodes");
        assert_eq!(aliased.variable_values["REGION"], "eu");
        assert!(!aliased.variable_values.is_empty());
    }

    #[test]
    fn import_provisioner_tags_are_omitted_unless_supplied() {
        // Omitted means "inherit the active version's tags server-side", so
        // the field must never materialize as null or {} on outgoing bodies;
        // an explicit map (even empty) rides exactly as sent.
        let plain = CreateTemplateVersionRequest {
            file_id: Some(
                "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55"
                    .parse()
                    .expect("uuid"),
            ),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&plain).expect("serialize"),
            json!({"file_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55"})
        );
        let tagged: CreateTemplateVersionRequest = serde_json::from_value(json!({
            "file_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "provisioner_tags": {"region": "eu", "scope": "user"}
        }))
        .expect("decode tagged import body");
        assert_eq!(
            tagged.provisioner_tags.as_ref().expect("tags")["region"],
            "eu"
        );
        assert_eq!(
            serde_json::to_value(&tagged).expect("serialize"),
            json!({
                "file_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
                "provisioner_tags": {"region": "eu", "scope": "user"}
            })
        );
        // An explicit empty map is a deliberate override (organization
        // scope, no inheritance) and must serialize as `{}`.
        let forced = CreateTemplateVersionRequest {
            provisioner_tags: Some(BTreeMap::new()),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&forced).expect("serialize empty override"),
            json!({"provisioner_tags": {}})
        );
    }

    #[test]
    fn dry_run_provisioner_tags_keep_omitted_explicit_and_empty_apart() {
        // Same three-state contract as the import body: absent (inherit),
        // explicit map (override), explicit empty map (force organization
        // scope). The strict deny_unknown_fields body accepts the new key.
        let omitted = super::CreateTemplateVersionDryRunRequest {
            workspace_name: "preview".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&omitted).expect("serialize"),
            json!({"workspace_name": "preview"})
        );
        let decoded: super::CreateTemplateVersionDryRunRequest = serde_json::from_value(json!({
            "workspace_name": "preview",
            "provisioner_tags": {"tier": "gold"}
        }))
        .expect("decode");
        assert_eq!(
            decoded.provisioner_tags.as_ref().expect("tags")["tier"],
            "gold"
        );
        let forced = super::CreateTemplateVersionDryRunRequest {
            workspace_name: "preview".to_owned(),
            provisioner_tags: Some(BTreeMap::new()),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&forced).expect("serialize"),
            json!({"workspace_name": "preview", "provisioner_tags": {}})
        );
        // Routing metadata is not a secret: tags stay visible in `Debug`
        // while the value-carrying collections stay redacted.
        let debug = format!("{decoded:?}");
        assert!(debug.contains("gold"), "tags should stay visible: {debug}");
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn upload_receipt_decodes_both_success_statuses_bodies() {
        // 201 (insert) and 200 (dedup) share one body shape.
        let receipt: super::TemplateFileUpload = serde_json::from_value(json!({
            "id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "hash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        }))
        .expect("decode");
        assert_eq!(
            receipt.hash,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn variable_rows_decode_the_reddacted_server_projection() {
        // Exactly the mounted `VariableResponse` serialization, including
        // the wire key rename (`type`) and the server-applied redaction.
        let rows: Vec<super::TemplateVariable> = serde_json::from_value(json!([
            {
                "name": "REGION", "description": "deploy region", "type": "string",
                "value": "eu", "default_value": "us", "required": true,
                "sensitive": false, "has_value": true
            },
            {
                "name": "TOKEN", "description": "", "type": "string",
                "value": "*redacted*", "default_value": "*redacted*",
                "required": false, "sensitive": true, "has_value": false
            }
        ]))
        .expect("decode");
        assert_eq!(rows[0].variable_type, "string");
        assert_eq!(rows[0].value, "eu");
        assert_eq!(rows[1].value, "*redacted*");
        assert!(rows[1].sensitive);
        assert!(!rows[1].has_value, "empty sensitive values stay hidden");
    }

    #[test]
    fn source_response_decodes_the_retained_files() {
        let source: super::TemplateVersionSource = serde_json::from_value(json!({
            "version_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "source_file_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a99",
            "files": [{"path": "main.tf", "content": "resource \"null_resource\" \"x\" {}"}]
        }))
        .expect("decode");
        assert_eq!(source.files.len(), 1);
        assert_eq!(source.files[0].path, "main.tf");
        let empty: super::TemplateVersionSource = serde_json::from_value(json!({
            "version_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "source_file_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a99",
            "files": []
        }))
        .expect("archive without retained files");
        assert!(empty.files.is_empty());
    }

    #[test]
    fn dry_run_request_matches_the_strict_body_and_redacts_values() {
        const RICH_SECRET: &str = "rich-dry-run-secret";
        const CLASSIC_SECRET: &str = "classic-dry-run-secret";

        let minimal = super::CreateTemplateVersionDryRunRequest {
            workspace_name: "preview".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&minimal).expect("serialize minimal"),
            json!({"workspace_name": "preview"})
        );

        let full = super::CreateTemplateVersionDryRunRequest {
            workspace_name: "preview".to_owned(),
            rich_parameter_values: vec![BuildParameter {
                name: "api_key".to_owned(),
                value: RICH_SECRET.to_owned(),
            }],
            variable_values: [("TOKEN".to_owned(), CLASSIC_SECRET.to_owned())]
                .into_iter()
                .collect(),
            provisioner_tags: Some(
                [("region".to_owned(), "eu".to_owned())]
                    .into_iter()
                    .collect(),
            ),
        };
        let encoded = serde_json::to_value(&full).expect("serialize full");
        assert_eq!(
            encoded,
            json!({
                "workspace_name": "preview",
                "rich_parameter_values": [{"name": "api_key", "value": RICH_SECRET}],
                "variable_values": {"TOKEN": CLASSIC_SECRET},
                "provisioner_tags": {"region": "eu"}
            })
        );
        assert_eq!(
            serde_json::from_value::<super::CreateTemplateVersionDryRunRequest>(encoded)
                .expect("round trip"),
            full
        );
        let debug = format!("{full:?}");
        assert!(!debug.contains(RICH_SECRET), "rich value leaked: {debug}");
        assert!(
            !debug.contains(CLASSIC_SECRET),
            "classic value leaked: {debug}"
        );

        let aliased: super::CreateTemplateVersionDryRunRequest = serde_json::from_value(json!({
            "workspace_name": "preview",
            "user_variable_values": {"TOKEN": "map-value"}
        }))
        .expect("map-valued alias decodes");
        assert_eq!(aliased.variable_values["TOKEN"], "map-value");
        assert!(
            serde_json::from_value::<super::CreateTemplateVersionDryRunRequest>(json!({
                "workspace_name": "preview",
                "user_variable_values": [{"name": "TOKEN", "value": "coder-shape"}]
            }))
            .is_err(),
            "Coder's array representation must not be silently accepted as a map"
        );
    }

    #[test]
    fn dry_run_job_decodes_the_control_job_projection() {
        let row = json!({
            "id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "template_version_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a66",
            "initiator_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a77",
            "status": "pending",
            "tags": {"region": "eu"},
            "created_at": "2026-01-01T00:00:00Z",
            "started_at": null,
            "completed_at": null,
            "canceled_at": null
        });
        let job: super::TemplateDryRunJob = serde_json::from_value(row.clone()).expect("decode");
        assert_eq!(job.status, crate::jobs::JobStatus::Pending);
        assert_eq!(job.tags["region"], "eu");
        assert_eq!(job.error, None);
        assert_eq!(
            serde_json::to_value(&job).expect("serialize"),
            row,
            "absent errors stay omitted and nullable timestamps stay explicit null"
        );

        let failed: super::TemplateDryRunJob = serde_json::from_value(json!({
            "id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "template_version_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a66",
            "initiator_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a77",
            "status": "failed",
            "tags": {},
            "error": "plan failed",
            "error_code": "PROVISIONER_FAILED",
            "created_at": "2026-01-01T00:00:00Z",
            "started_at": "2026-01-01T00:00:01Z",
            "completed_at": "2026-01-01T00:00:02Z",
            "canceled_at": null
        }))
        .expect("failed job");
        assert_eq!(failed.error.as_deref(), Some("plan failed"));
        assert!(failed.completed_at.is_some());
    }

    #[test]
    fn example_manifest_decodes_rows_and_the_empty_envelope() {
        let row = json!({
            "id": "docker-local",
            "name": "Docker (local)",
            "description": "A local Docker workspace",
            "icon": "/icon/docker.svg",
            "tags": ["linux", "docker"],
            "path": "templates/docker-local",
            "markdown": ""
        });
        let example: super::TemplateExample =
            serde_json::from_value(row.clone()).expect("example row");
        assert_eq!(example.path, "templates/docker-local");
        let list: super::TemplateExampleList = serde_json::from_value(json!({
            "examples": [row], "total": 1
        }))
        .expect("example envelope");
        assert_eq!(list.examples, [example]);
        assert_eq!(list.total, 1);

        let empty: super::TemplateExampleList =
            serde_json::from_value(json!({"examples": [], "total": 0})).expect("empty envelope");
        assert!(empty.examples.is_empty());
        assert_eq!(empty.total, 0);
    }
}
