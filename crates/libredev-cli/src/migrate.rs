//! `migrate from-coder`: the spec 24 importer for this build.
//!
//! Spec 24 defines a live source channel (`--url` plus a read-only
//! `--token-env` session, optionally joined with direct database reads).
//! This build delivers the planning half and the target-write half of that
//! design and refuses the live channel itself. Section 9.1 of the spec
//! prescribes exactly the shape used here as the bundle container: "one
//! capture run against a real deployment stores every HTTP request/response
//! as httptest fixtures; the importer's source-reader runs fully offline
//! against them". A bundle directory is therefore a capture of codersdk
//! response bodies plus the template source files, and the planner never
//! opens a socket.
//!
//! Bundle layout (lane-defined; see the HANDOFFS note "bundle capture
//! tool"):
//!
//! ```text
//! <bundle>/
//!   manifest.json            format libredev-import/coder-bundle/1
//!   api/<name>.json          one capture file per codersdk response
//!   files/<file_id>.tar      template sources, uncompressed tars
//! ```
//!
//! Unknown `api/<name>.json` captures are not guessed at: each one becomes
//! a loud refusal naming the spec gap (spec 24 section 3 is the mapping
//! table, and anything outside it is unmappable by definition).
//!
//! Template archives do not cross the provider boundary unchanged. Before any
//! upload, `migrate/template_compatibility.rs` applies the reviewed deterministic
//! Coder-to-libredev transformation in `reports/coder-template-compatibility.md`;
//! unsupported constructs refuse the version instead of being dropped or
//! approximated. The plan and mapping record the transformed archive hash for
//! idempotent reconciliation.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cli::{FromCoderArgs, PasswordPolicyChoice, TemplateVersionScope};
use crate::client::{self, ControlPlane};
use crate::{Context, ok_status};

mod template_compatibility;
pub use template_compatibility::{TransformedArchive, transform_archive};

/// `manifest.format` value this build accepts.
pub const BUNDLE_FORMAT: &str = "libredev-import/coder-bundle/1";

/// `api/` capture names this build knows how to plan or report. Anything
/// else in `api/` refuses (spec 24 section 3 does not define a mapping).
pub const KNOWN_CAPTURES: &[&str] = &[
    "api_keys",
    "audit",
    "build_states",
    "groups",
    "notification_preferences",
    "oauth2_apps",
    "organization_members",
    "organizations",
    "provisioner_daemons",
    "template_version_rich_parameters",
    "template_versions",
    "templates",
    "user_secrets",
    "users",
    "workspace_build_parameters",
    "workspace_builds",
    "workspace_secrets",
    "workspaces",
];

/// Template source extensions the target validator accepts (mirrors
/// `templates push`; see `PUSH_ALLOWED_EXTENSIONS` in the crate root).
const SOURCE_ALLOWLIST: &[&str] = &[
    ".tf", ".tfvars", ".tf.json", ".tpl", ".md", ".sh", ".json", ".yaml", ".yml",
];

/// Archive entries dropped before the allowlist check, mirroring the
/// push-side validator.
const SOURCE_IGNORED_PREFIXES: &[&str] = &[".git/", ".terraform/"];
const SOURCE_IGNORED_NAMES: &[&str] = &[".DS_Store"];

/// Site roles the importer maps 1:1. Spec 24 section 3 lists the rename
/// table as undefined, so any other name refuses instead of guessing.
const MAPPED_SITE_ROLES: &[&str] = &["owner", "member", "auditor"];

/// The one in-org role the importer maps 1:1 (same name on both sides).
const MAPPED_ORG_ROLE: &str = "organization-admin";

/// `manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    /// Must equal [`BUNDLE_FORMAT`].
    pub format: String,
    /// Source deployment URL (recorded, never contacted).
    pub source_url: String,
    /// `codersdk` version that produced the capture.
    pub coder_version: String,
    /// Capture timestamp.
    pub captured_at: String,
}

/// One `api/organizations.json` row.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OrgRow {
    /// Coder organization id.
    #[serde(default)]
    pub id: String,
    /// Slug.
    #[serde(default)]
    pub name: String,
    /// Human label.
    #[serde(default)]
    pub display_name: String,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Icon URL.
    #[serde(default)]
    pub icon: String,
    /// Whether this was the source default organization.
    #[serde(default)]
    pub is_default: bool,
}

/// One `api/users.json` row (site users).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct UserRow {
    /// Coder user id.
    #[serde(default)]
    pub id: String,
    /// Login handle.
    #[serde(default)]
    pub username: String,
    /// Full name.
    #[serde(default)]
    pub name: String,
    /// Email.
    #[serde(default)]
    pub email: String,
    /// `active` or `suspended`.
    #[serde(default)]
    pub status: String,
    /// Quiet-hours schedule captured from Coder. The planner retains the raw
    /// value and applies supported daily-cron schedules after user
    /// reconciliation; unsupported values produce an explicit refusal.
    #[serde(default)]
    pub quiet_hours_schedule: String,
    /// Coder organization ids the user belongs to.
    #[serde(default)]
    pub organization_ids: Vec<String>,
    /// Site role objects (`[{ "name": "owner", ... }]`).
    #[serde(default)]
    pub roles: Vec<Value>,
}

impl UserRow {
    /// Site role names attached to this user row.
    pub fn role_names(&self) -> Vec<String> {
        self.roles
            .iter()
            .filter_map(|role| role.get("name").and_then(Value::as_str))
            .map(str::to_owned)
            .collect()
    }
}

/// One `api/organization_members.json` row.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MemberRow {
    /// Coder organization id.
    #[serde(default)]
    pub organization_id: String,
    /// Coder user id.
    #[serde(default)]
    pub user_id: String,
    /// In-org role names.
    #[serde(default)]
    pub roles: Vec<String>,
}

/// One `api/groups.json` row.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct GroupRow {
    /// Coder group id.
    #[serde(default)]
    pub id: String,
    /// Slug.
    #[serde(default)]
    pub name: String,
    /// Human label.
    #[serde(default)]
    pub display_name: String,
    /// Avatar URL.
    #[serde(default)]
    pub avatar_url: String,
    /// Owning coder organization id.
    #[serde(default)]
    pub organization_id: String,
    /// Generic whole credits/day, captured as either a JSON string or number.
    #[serde(default, deserialize_with = "deserialize_string_or_number")]
    pub quota_allowance: String,
    /// Group source (`user`, `oidc`, `github`, ...).
    #[serde(default)]
    pub source: String,
    /// Members.
    #[serde(default)]
    pub members: Vec<GroupMemberRow>,
}

/// One member entry inside `api/groups.json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct GroupMemberRow {
    /// Coder user id.
    #[serde(default)]
    pub user_id: String,
    /// Login handle.
    #[serde(default)]
    pub username: String,
}

/// One `api/templates.json` row.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct TemplateRow {
    /// Coder template id.
    #[serde(default)]
    pub id: String,
    /// Slug.
    #[serde(default)]
    pub name: String,
    /// Human label.
    #[serde(default)]
    pub display_name: String,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Icon URL.
    #[serde(default)]
    pub icon: String,
    /// Owning coder organization id.
    #[serde(default)]
    pub organization_id: String,
    /// Active version id.
    #[serde(default)]
    pub default_active_version_id: String,
    /// Per-user template ACL entries; the target create body has none.
    #[serde(default)]
    pub user_acl: Vec<Value>,
    /// Per-group template ACL entries.
    #[serde(default)]
    pub group_acl: Vec<Value>,
}

/// One `api/template_versions.json` row.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct VersionRow {
    /// Coder version id.
    #[serde(default)]
    pub id: String,
    /// Owning coder template id.
    #[serde(default)]
    pub template_id: String,
    /// Version name.
    #[serde(default)]
    pub name: String,
    /// Commit message.
    #[serde(default)]
    pub message: String,
    /// Whether the version was archived on the source.
    #[serde(default)]
    pub archived: bool,
    /// Build job summary.
    #[serde(default)]
    pub job: VersionJobRow,
}

/// The `job` object inside `api/template_versions.json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct VersionJobRow {
    /// Uploaded source file id (`files/<file_id>.tar`).
    #[serde(default)]
    pub file_id: String,
    /// Import job status on the source (informational).
    #[serde(default)]
    pub status: String,
}

/// One `api/workspaces.json` row.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct WorkspaceRow {
    /// Coder workspace id.
    #[serde(default)]
    pub id: String,
    /// Name.
    #[serde(default)]
    pub name: String,
    /// Owner login handle.
    #[serde(default)]
    pub owner_username: String,
    /// Template slug.
    #[serde(default)]
    pub template_name: String,
    /// Autostart cron schedule.
    #[serde(default)]
    pub autostart_schedule: String,
    /// Auto-stop TTL in milliseconds.
    #[serde(default)]
    pub ttl_ms: i64,
}

/// One `api/workspace_builds.json` row.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct BuildRow {
    /// Coder build id.
    #[serde(default)]
    pub id: String,
    /// Owning coder workspace id.
    #[serde(default)]
    pub workspace_id: String,
    /// Build number.
    #[serde(default)]
    pub build_number: i64,
}

/// The importer's view of what to import and how (parsed from
/// [`FromCoderArgs`]).
#[derive(Debug, Clone)]
pub struct Selection {
    /// Organizations to import; [`OrgFilter::All`] imports every captured
    /// organization.
    pub orgs: OrgFilter,
    /// Entity groups to act on.
    pub entities: Entities,
    /// Whether archived template versions are included.
    pub versions: TemplateVersionScope,
    /// Password handling policy.
    pub password_policy: PasswordPolicyChoice,
    /// Plan only; send no request.
    pub dry_run: bool,
    /// Keep going after a failed action.
    pub continue_on_error: bool,
    /// Directory for `plan.json`, `report.json`, and the mapping default.
    pub workdir: PathBuf,
    /// coder-to-libredev mapping file.
    pub mapping: PathBuf,
}

/// Organization selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrgFilter {
    /// Every organization in the capture.
    All,
    /// The named organizations.
    Names(Vec<String>),
}

/// Entity group toggles (`--entities`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // entity group toggles, one bool each
pub struct Entities {
    /// Organizations.
    pub orgs: bool,
    /// Users (site scope, membership-independent).
    pub users: bool,
    /// Organization memberships and in-org roles.
    pub members: bool,
    /// Groups and group membership.
    pub groups: bool,
    /// Templates, versions, and activation.
    pub templates: bool,
}

impl Entities {
    /// Every entity group enabled.
    #[must_use]
    pub fn all() -> Self {
        Self {
            orgs: true,
            users: true,
            members: true,
            groups: true,
            templates: true,
        }
    }

    /// Parse a comma-separated `--entities` value.
    ///
    /// # Errors
    ///
    /// Unknown names error with the accepted list (no silent typos).
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.trim().eq_ignore_ascii_case("all") {
            return Ok(Self::all());
        }
        let mut out = Self {
            orgs: false,
            users: false,
            members: false,
            groups: false,
            templates: false,
        };
        for name in raw.split(',').map(str::trim).filter(|n| !n.is_empty()) {
            match name {
                "orgs" => out.orgs = true,
                "users" => out.users = true,
                "members" => out.members = true,
                "groups" => out.groups = true,
                "templates" => out.templates = true,
                other => bail!(
                    "unknown --entities value {other:?}; choose from: orgs, users, members, \
                     groups, templates, all"
                ),
            }
        }
        Ok(out)
    }

    fn names(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.orgs {
            names.push("orgs");
        }
        if self.users {
            names.push("users");
        }
        if self.members {
            names.push("members");
        }
        if self.groups {
            names.push("groups");
        }
        if self.templates {
            names.push("templates");
        }
        names
    }
}

impl Selection {
    /// Resolve CLI flags into a selection rooted at `cwd`.
    ///
    /// # Errors
    ///
    /// Invalid `--entities` values and `--orgs`/`--all-orgs` combinations
    /// error here.
    pub fn from_args(args: &FromCoderArgs, cwd: &Path) -> Result<Self> {
        if !args.orgs.is_empty() && args.all_orgs {
            bail!("pass either --orgs or --all-orgs, not both");
        }
        let orgs = if args.orgs.is_empty() {
            OrgFilter::All
        } else {
            OrgFilter::Names(args.orgs.clone())
        };
        let entities = args
            .entities
            .as_deref()
            .map(Entities::parse)
            .transpose()?
            .unwrap_or_else(Entities::all);
        let workdir = args.workdir.clone().unwrap_or_else(|| cwd.to_path_buf());
        let mapping = args
            .mapping
            .clone()
            .unwrap_or_else(|| workdir.join("coder-to-libredev.json"));
        Ok(Self {
            orgs,
            entities,
            versions: args.template_versions,
            password_policy: args.password_policy,
            dry_run: args.dry_run,
            continue_on_error: args.continue_on_error,
            workdir,
            mapping,
        })
    }

    /// Whether `name` is inside the organization selection.
    #[must_use]
    pub fn selects_org(&self, name: &str) -> bool {
        match &self.orgs {
            OrgFilter::All => true,
            OrgFilter::Names(names) => names.iter().any(|n| n == name),
        }
    }
}

/// A validated bundle: manifest, parsed `api/` captures, and the
/// directory that holds `files/`.
#[derive(Debug)]
pub struct Bundle {
    /// Bundle root directory.
    pub dir: PathBuf,
    /// Parsed `manifest.json`.
    pub manifest: Manifest,
    /// `api/<name>.json` bodies keyed by `<name>`.
    pub captures: BTreeMap<String, Value>,
}

impl Bundle {
    /// One capture body, if present.
    #[must_use]
    pub fn capture(&self, name: &str) -> Option<&Value> {
        self.captures.get(name)
    }

    /// Deserialize the array rows of one capture (`{ "<key>": [...] }`).
    /// A missing capture reads as an empty list.
    fn rows<T>(&self, name: &str, key: &str) -> Result<Vec<T>>
    where
        T: serde::de::DeserializeOwned,
    {
        let Some(body) = self.capture(name) else {
            return Ok(Vec::new());
        };
        let items = body.get(key).and_then(Value::as_array).ok_or_else(|| {
            anyhow!("capture api/{name}.json has no array under \"{key}\"; refusing")
        })?;
        items
            .iter()
            .map(|row| {
                serde_json::from_value(row.clone())
                    .with_context(|| format!("capture api/{name}.json has an unreadable row"))
            })
            .collect()
    }

    /// Deserialize one capture shaped as a map of arrays (rich parameters,
    /// build parameters, user secrets, notification preferences).
    fn map_rows<T>(&self, name: &str) -> Result<BTreeMap<String, Vec<T>>>
    where
        T: serde::de::DeserializeOwned,
    {
        let Some(body) = self.capture(name) else {
            return Ok(BTreeMap::new());
        };
        let mut out = BTreeMap::new();
        let object = body
            .as_object()
            .ok_or_else(|| anyhow!("capture api/{name}.json is not a JSON object; refusing"))?;
        for (key, rows) in object {
            let rows: Vec<T> = serde_json::from_value(rows.clone())
                .with_context(|| format!("capture api/{name}.json entry {key} is unreadable"))?;
            out.insert(key.clone(), rows);
        }
        Ok(out)
    }

    /// Template source archive for a captured file id, if bundled.
    #[must_use]
    pub fn file_path(&self, file_id: &str) -> PathBuf {
        self.dir.join("files").join(format!("{file_id}.tar"))
    }
}

/// Read, verify, and parse a bundle directory.
///
/// # Errors
///
/// A missing/unreadable `manifest.json`, a wrong `format`, or any malformed
/// capture file errors with the offending path named.
pub fn load_bundle(dir: &Path) -> Result<Bundle> {
    if !dir.is_dir() {
        bail!(
            "bundle {} is not a directory: the Coder importer reads a captured export \
             bundle (spec 24 section 2)",
            dir.display()
        );
    }
    let manifest_path = dir.join("manifest.json");
    let manifest: Manifest = serde_json::from_value(
        read_json(&manifest_path)
            .with_context(|| format!("cannot read {}", manifest_path.display()))?,
    )
    .with_context(|| format!("cannot parse {}", manifest_path.display()))?;
    if manifest.format != BUNDLE_FORMAT {
        bail!(
            "{} declares format {:?}; this build reads {BUNDLE_FORMAT} bundles",
            manifest_path.display(),
            manifest.format
        );
    }
    let mut captures = BTreeMap::new();
    let api_dir = dir.join("api");
    if api_dir.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(&api_dir)
            .with_context(|| format!("cannot read {}", api_dir.display()))?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
            .collect();
        entries.sort();
        for path in entries {
            let Some(stem) = path
                .file_stem()
                .and_then(std::ffi::OsStr::to_str)
                .map(str::to_owned)
            else {
                continue;
            };
            let body: Value =
                read_json(&path).with_context(|| format!("cannot read {}", path.display()))?;
            captures.insert(stem, body);
        }
    } else {
        bail!(
            "bundle {} has no api/ directory of captured responses",
            dir.display()
        );
    }
    Ok(Bundle {
        dir: dir.to_path_buf(),
        manifest,
        captures,
    })
}

/// Parse one JSON file.
fn read_json(path: &Path) -> Result<Value> {
    let text = fs::read_to_string(path)?;
    serde_json::from_str(&text).map_err(Into::into)
}

/// Parse Coder's generic whole-credit group allowance. Duration strings are
/// rejected rather than converted: quota-v1 milliseconds are not credits.
fn parse_credit_allowance(raw: &str) -> Option<i64> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    match raw.parse::<i64>() {
        Ok(value) if value >= 0 => Some(value),
        _ => None,
    }
}

/// Accept either JSON strings or numbers in captured Coder group responses.
fn deserialize_string_or_number<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    match value {
        Value::String(value) => Ok(value),
        Value::Number(value) => Ok(value.to_string()),
        Value::Null => Ok(String::new()),
        other => Err(serde::de::Error::custom(format!(
            "expected a string or number, got {other}"
        ))),
    }
}

/// Source-side facts recorded in every plan (never absolute paths, so the
/// golden files are stable across machines).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BundleInfo {
    /// Captured source deployment URL.
    pub source_url: String,
    /// Source `codersdk` version.
    pub coder_version: String,
    /// Capture timestamp.
    pub captured_at: String,
}

/// One planned target write. The executor maps each action onto client
/// calls; dry-run prints the same rows it would apply.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Action {
    /// Ordered import phase (`organizations`, `users`, `org-members`,
    /// `groups`, `templates`).
    pub phase: String,
    /// Action discriminator (see `apply_action`).
    pub kind: String,
    /// Stable natural key (`dev`, `alice`, `dev:alice`, `dev/base`).
    pub key: String,
    /// Owning organization, when the action is org-scoped.
    pub org: Option<String>,
    /// Data the executor needs (and the report echoes).
    pub body: Value,
    /// Honest notes attached to this action (dropped fields, drift).
    pub notes: Vec<String>,
}

/// A loud refusal: the importer names what it found, why this build
/// cannot map it, and what the operator should do.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Refusal {
    /// Phase the refusal belongs to.
    pub phase: String,
    /// Entity that cannot be imported.
    pub entity: String,
    /// Why the mapping is impossible in this build (names the spec gap).
    pub reason: String,
    /// Operator-facing next step.
    pub advice: String,
}

/// One manual-inventory row (spec 24 section 8: reported, never applied).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ManualRow {
    /// Manual section (`workspaces`, `secrets`, `api-keys`, ...).
    pub section: String,
    /// Entity identity (`workspace alice/gpu`, `api key alice/ci`, ...).
    pub entity: String,
    /// Everything an operator needs to recreate it by hand.
    pub detail: Value,
    /// Why the importer cannot do it.
    pub note: String,
}

/// The full offline plan for one bundle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Plan {
    /// Source bundle identity.
    pub bundle: BundleInfo,
    /// Organizations the plan covers, in import order.
    pub organizations: Vec<String>,
    /// Entity groups the plan acts on.
    pub entities: Vec<String>,
    /// Planned target writes, in execution order.
    pub actions: Vec<Action>,
    /// Loud refusals (plan and run both print these).
    pub refusals: Vec<Refusal>,
    /// Manual inventory (spec 24 section 8).
    pub manual: Vec<ManualRow>,
    /// Drift and drop notes that apply to planned actions.
    pub notes: Vec<String>,
}

/// What one bundled template archive failed (or passed) pre-flight on.
enum ArchiveOutcome {
    Clean(usize),
    Disallowed(Vec<String>),
    NotATar,
    Unreadable(String),
}

/// Pre-flight a bundled template archive against the target validator:
/// uncompressed-tar magic plus the push allowlist.
fn inspect_archive(path: &Path) -> ArchiveOutcome {
    let Ok(bytes) = fs::read(path) else {
        return ArchiveOutcome::Unreadable(format!("cannot read {}", path.display()));
    };
    if bytes.len() < 263 || &bytes[257..262] != b"ustar" {
        return ArchiveOutcome::NotATar;
    }
    let mut archive = tar::Archive::new(std::io::Cursor::new(&bytes));
    let Ok(entries) = archive.entries() else {
        return ArchiveOutcome::NotATar;
    };
    let mut clean = 0usize;
    let mut violations = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        if entry.header().entry_type().is_dir() {
            continue;
        }
        let Ok(raw) = entry.path() else {
            violations.push("<unreadable path>".to_owned());
            continue;
        };
        let raw = raw.to_string_lossy().trim_start_matches("./").to_owned();
        if raw.is_empty() || raw.split('/').any(|part| part == "..") || raw.starts_with('/') {
            violations.push(format!("{raw} (path escape)"));
            continue;
        }
        let base = raw.rsplit('/').next().unwrap_or(raw.as_str());
        if SOURCE_IGNORED_NAMES.contains(&base)
            || SOURCE_IGNORED_PREFIXES.iter().any(|p| raw.starts_with(p))
            || base.ends_with(".tfstate")
        {
            continue;
        }
        if SOURCE_ALLOWLIST.iter().any(|ext| raw.ends_with(ext)) {
            clean += 1;
        } else {
            violations.push(raw);
        }
    }
    if violations.is_empty() {
        ArchiveOutcome::Clean(clean)
    } else {
        ArchiveOutcome::Disallowed(violations)
    }
}

/// Build the complete offline plan for a bundle.
///
/// # Errors
///
/// `--orgs` names the capture does not contain error out; every other
/// unmappable input becomes a refusal row instead (the plan is still
/// produced so operators see the whole gap list at once).
pub fn build_plan(bundle: &Bundle, sel: &Selection) -> Result<Plan> {
    let orgs: Vec<OrgRow> = bundle.rows("organizations", "organizations")?;
    let org_names: BTreeMap<&str, &str> = orgs
        .iter()
        .map(|row| (row.id.as_str(), row.name.as_str()))
        .collect();
    let captured: Vec<&str> = orgs.iter().map(|row| row.name.as_str()).collect();
    if let OrgFilter::Names(requested) = &sel.orgs
        && let Some(unknown) = requested
            .iter()
            .find(|name| !captured.contains(&name.as_str()))
    {
        bail!(
            "--orgs names unknown organization {unknown:?}: the capture contains {}",
            if captured.is_empty() {
                "no organizations".to_owned()
            } else {
                captured.join(", ")
            }
        );
    }
    let organizations: Vec<String> = orgs
        .iter()
        .filter(|row| sel.selects_org(&row.name))
        .map(|row| row.name.clone())
        .collect();
    let mut plan = Plan {
        bundle: BundleInfo {
            source_url: bundle.manifest.source_url.clone(),
            coder_version: bundle.manifest.coder_version.clone(),
            captured_at: bundle.manifest.captured_at.clone(),
        },
        organizations: organizations.clone(),
        entities: sel
            .entities
            .names()
            .into_iter()
            .map(str::to_owned)
            .collect(),
        actions: Vec::new(),
        refusals: Vec::new(),
        manual: Vec::new(),
        notes: Vec::new(),
    };

    plan_unknown_captures(bundle, &mut plan);
    if sel.entities.orgs {
        plan_orgs(&orgs, sel, &mut plan);
    }
    let users: Vec<UserRow> = bundle.rows("users", "users")?;
    let preferences = notification_preferences(bundle)?;
    if sel.entities.users {
        plan_users(&users, &mut plan);
        plan_user_settings(&users, &preferences, &mut plan);
    } else if users
        .iter()
        .any(|user| !user.quiet_hours_schedule.is_empty())
        || preferences.values().any(|prefs| !prefs.rows.is_empty())
    {
        plan.notes.push(
            "user quiet-hours or notification preferences were captured but are not planned because the entity selection excludes users; no settings were applied"
                .to_owned(),
        );
    }
    let members: Vec<MemberRow> = bundle.rows("organization_members", "members")?;
    if sel.entities.members {
        plan_members(&members, &org_names, &users, sel, &mut plan);
    }
    let groups: Vec<GroupRow> = bundle.rows("groups", "groups")?;
    if sel.entities.groups {
        plan_groups(&groups, &org_names, sel, &mut plan);
    }
    if sel.entities.templates {
        plan_templates(bundle, &org_names, sel, &mut plan)?;
    }
    plan_workspace_refusals(bundle, &mut plan)?;
    plan_manual_sections(bundle, &users, &org_names, &mut plan)?;
    Ok(plan)
}

/// Unknown `api/*.json` captures refuse; guessing a mapping is how bad
/// migrations happen (spec 24 section 3 defines the whole mapping table).
fn plan_unknown_captures(bundle: &Bundle, plan: &mut Plan) {
    for name in bundle.captures.keys() {
        if KNOWN_CAPTURES.contains(&name.as_str()) {
            continue;
        }
        plan.refusals.push(Refusal {
            phase: "bundle".to_owned(),
            entity: format!("capture api/{name}.json"),
            reason: format!(
                "capture {name} has no defined coder-to-libredev mapping: spec 24 section 3 \
                 does not map {name} to a libredev row, so this build refuses to invent one"
            ),
            advice: format!(
                "report api/{name}.json to the spec owners as a spec-24 gap, or delete the \
                 capture from the bundle to silence this refusal"
            ),
        });
    }
}

/// Organization rows import 1:1 except for the default flag.
fn plan_orgs(orgs: &[OrgRow], sel: &Selection, plan: &mut Plan) {
    for row in orgs.iter().filter(|row| sel.selects_org(&row.name)) {
        let mut notes: Vec<String> = Vec::new();
        if row.is_default {
            notes.push(
                "source default organization: the target default organization is created by \
                 `server migrate`, and the delivered API has no re-flag route (spec 24 \
                 section 10 leaves default-org marking open)"
                    .to_owned(),
            );
        }
        plan.actions.push(Action {
            phase: "organizations".to_owned(),
            kind: "organization".to_owned(),
            key: row.name.clone(),
            org: Some(row.name.clone()),
            body: json!({
                "coder_id": row.id,
                "name": row.name,
                "display_name": row.display_name,
                "description": row.description,
                "icon": row.icon,
                "is_default": row.is_default,
            }),
            notes,
        });
    }
}

/// Site users, with role filtering and the password policy note.
fn plan_users(users: &[UserRow], plan: &mut Plan) {
    for row in users {
        let mut roles = Vec::new();
        for role in row.role_names() {
            if MAPPED_SITE_ROLES.contains(&role.as_str()) {
                roles.push(role);
            } else {
                plan.refusals.push(Refusal {
                    phase: "users".to_owned(),
                    entity: format!("user {} role {role}", row.username),
                    reason: format!(
                        "site role {role} is outside the importer's 1:1 rename table \
                         ({}); spec 24 section 3 leaves the rename table for custom roles \
                         undefined",
                        MAPPED_SITE_ROLES.join(", ")
                    ),
                    advice: format!(
                        "create or map {role} on the target after import and assign it to {} \
                         by hand",
                        row.username
                    ),
                });
            }
        }
        let suspended = row.status == "suspended";
        let mut notes: Vec<String> = Vec::new();
        if suspended {
            notes.push(
                "source status suspended: created as dormant, and an already-existing target \
                 account is suspended instead (spec 24 section 1 has no dormant/suspended \
                 rename table)"
                    .to_owned(),
            );
        }
        if !row.quiet_hours_schedule.is_empty() {
            notes.push(format!(
                "quiet_hours_schedule {:?} is retained for post-reconciliation application through /users/{{user}}/quiet-hours",
                row.quiet_hours_schedule
            ));
        }
        notes.push(
            "no password is imported (spec 24 section 1: password hashes are one-way); the \
             account activates through the target password reset flow"
                .to_owned(),
        );
        notes.push(
            "created_at and last_seen_at are not backdated (spec 24 section 10 keeps \
             backdating as an open question)"
                .to_owned(),
        );
        plan.actions.push(Action {
            phase: "users".to_owned(),
            kind: "user".to_owned(),
            key: row.username.clone(),
            org: None,
            body: json!({
                "coder_id": row.id,
                "username": row.username,
                "name": row.name,
                "email": row.email,
                "status": if suspended { "dormant" } else { "active" },
                "suspended": suspended,
                "roles": roles,
                "organization_ids": row.organization_ids,
                "quiet_hours_schedule": row.quiet_hours_schedule,
            }),
            notes,
        });
    }
}

/// Per-user settings are separate actions so they run only after every user
/// create/reconcile action. The raw quiet-hours value remains on the user action
/// even when the target cannot represent it; no value is silently discarded.
fn plan_user_settings(
    users: &[UserRow],
    preferences: &BTreeMap<String, UserPreferences>,
    plan: &mut Plan,
) {
    for user in users {
        if !user.quiet_hours_schedule.is_empty() {
            match normalize_quiet_hours(&user.quiet_hours_schedule) {
                Ok(schedule) => plan.actions.push(Action {
                    phase: "users".to_owned(),
                    kind: "quiet-hours".to_owned(),
                    key: user.username.clone(),
                    org: None,
                    body: json!({
                        "coder_id": user.id,
                        "username": user.username,
                        "schedule": schedule,
                        "source_schedule": user.quiet_hours_schedule,
                    }),
                    notes: vec![
                        "applied after user creation/reconciliation; deployment policy and current settings are checked before writing"
                            .to_owned(),
                    ],
                }),
                Err(error) => plan.refusals.push(Refusal {
                    phase: "quiet-hours".to_owned(),
                    entity: format!("user {} quiet hours", user.username),
                    reason: format!(
                        "source schedule {:?} cannot be represented by the target daily-cron route: {error:#}; the raw value remains in the user action and is not applied",
                        user.quiet_hours_schedule
                    ),
                    advice: "re-capture or explicitly rewrite the schedule as a daily cron with day-of-month, month, and day-of-week set to *; do not treat the source value as migrated".to_owned(),
                }),
            }
        }
        if let Some(preferences) = preferences.get(&user.id)
            && !preferences.rows.is_empty()
        {
            if let Some(invalid) = preferences
                .rows
                .iter()
                .find(|row| row.identifier().is_empty())
            {
                plan.refusals.push(Refusal {
                    phase: "notification-preferences".to_owned(),
                    entity: format!("user {} notification preferences", user.username),
                    reason: format!(
                        "preference {:?} has no source notification-template identifier; no preferences for this user will be applied",
                        invalid.disabled
                    ),
                    advice: "re-capture the template_name or notification-template UUID and re-run; unknown or ambiguous target mappings also refuse before any preference write".to_owned(),
                });
                continue;
            }
            plan.actions.push(Action {
                phase: "users".to_owned(),
                kind: "notification-preferences".to_owned(),
                key: user.username.clone(),
                org: None,
                body: json!({
                    "coder_id": user.id,
                    "username": user.username,
                    "preferences": preferences.rows,
                    "map_shape": preferences.shape.as_str(),
                }),
                notes: vec![
                    "source template identifiers resolve through GET /notifications/templates; zero or multiple target matches refuse before any preference write"
                        .to_owned(),
                ],
            });
        }
    }
    for owner in preferences.keys() {
        if !users.iter().any(|user| &user.id == owner) {
            plan.refusals.push(Refusal {
                phase: "notification-preferences".to_owned(),
                entity: format!("source user {owner} notification preferences"),
                reason: "preference capture names a user absent from api/users.json; no target mapping was invented".to_owned(),
                advice: "re-capture the owning user or remove the orphaned capture explicitly after reviewing its values".to_owned(),
            });
        }
    }
}

/// Org memberships; unknown org-scoped role names pass through with a
/// verify-hint because the target role catalog is runtime state.
fn plan_members(
    members: &[MemberRow],
    org_names: &BTreeMap<&str, &str>,
    users: &[UserRow],
    sel: &Selection,
    plan: &mut Plan,
) {
    let user_names: BTreeMap<&str, &str> = users
        .iter()
        .map(|row| (row.id.as_str(), row.username.as_str()))
        .collect();
    for row in members {
        let Some(org) = org_names.get(row.organization_id.as_str()).copied() else {
            continue;
        };
        if !sel.selects_org(org) {
            continue;
        }
        let username = user_names
            .get(row.user_id.as_str())
            .copied()
            .unwrap_or(row.user_id.as_str());
        let mut notes = Vec::new();
        let mut roles = Vec::new();
        for role in &row.roles {
            if role == MAPPED_ORG_ROLE {
                roles.push(role.clone());
            } else {
                roles.push(role.clone());
                notes.push(format!(
                    "org role {role} is passed through by name: verify a role named {role} \
                     exists in {org} on the target (spec 24 section 3 defines no rename \
                     table for org roles)"
                ));
            }
        }
        plan.actions.push(Action {
            phase: "org-members".to_owned(),
            kind: "member".to_owned(),
            key: format!("{org}:{username}"),
            org: Some(org.to_owned()),
            body: json!({
                "coder_id": format!("{}:{}", row.organization_id, row.user_id),
                "user_coder_id": row.user_id,
                "username": username,
                "roles": roles,
            }),
            notes,
        });
    }
}

/// Groups, including generic credit allowances and the synced source note.
/// Legacy duration values are dropped with an explicit migration note.
fn plan_groups(
    groups: &[GroupRow],
    org_names: &BTreeMap<&str, &str>,
    sel: &Selection,
    plan: &mut Plan,
) {
    for row in groups {
        let Some(org) = org_names.get(row.organization_id.as_str()).copied() else {
            continue;
        };
        if !sel.selects_org(org) {
            continue;
        }
        let mut notes = Vec::new();
        let quota = if row.quota_allowance.is_empty() {
            None
        } else if let Some(credits) = parse_credit_allowance(&row.quota_allowance) {
            Some(credits)
        } else {
            notes.push(format!(
                "quota_allowance {:?} is not a non-negative whole credit/day value; dropped (durations and milliseconds are never converted to credits)",
                row.quota_allowance
            ));
            None
        };
        if row.source != "user" {
            notes.push(format!(
                "group source is {:?}: imported as a static group; the source sync loop is \
                 not part of the import and drifts silently until re-synced by hand",
                row.source
            ));
        }
        let members: Vec<&str> = row
            .members
            .iter()
            .map(|member| {
                if member.username.is_empty() {
                    member.user_id.as_str()
                } else {
                    member.username.as_str()
                }
            })
            .collect();
        plan.actions.push(Action {
            phase: "groups".to_owned(),
            kind: "group".to_owned(),
            key: format!("{org}/{}", row.name),
            org: Some(org.to_owned()),
            body: json!({
                "coder_id": row.id,
                "name": row.name,
                "display_name": row.display_name,
                "avatar_url": row.avatar_url,
                "quota_allowance_credits": quota,
                "source": row.source,
                "members": members,
            }),
            notes,
        });
    }
}

/// One `template_version_rich_parameters.json` entry.
#[derive(Debug, Clone, Default, Deserialize)]
struct RichParamRow {
    #[serde(default)]
    name: String,
    #[serde(default)]
    sensitive: bool,
}

/// One `workspace_build_parameters.json` entry.
#[derive(Debug, Clone, Default, Deserialize)]
struct BuildParamRow {
    #[serde(default)]
    name: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    sensitive: bool,
}

/// One `workspace_secrets.json` entry.
#[derive(Debug, Clone, Default, Deserialize)]
struct WorkspaceSecretRow {
    #[serde(default)]
    workspace_id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    env_name: String,
    #[serde(default)]
    enabled: bool,
}

/// One `user_secrets.json` entry.
#[derive(Debug, Clone, Default, Deserialize)]
struct UserSecretRow {
    #[serde(default)]
    name: String,
    #[serde(default)]
    env_name: String,
    #[serde(default)]
    enabled: bool,
}

/// One `api_keys.json` entry.
#[derive(Debug, Clone, Default, Deserialize)]
struct ApiKeyRow {
    #[serde(default)]
    user_id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    expires_at: String,
}

/// One `provisioner_daemons.json` entry.
#[derive(Debug, Clone, Default, Deserialize)]
struct DaemonRow {
    #[serde(default)]
    name: String,
    #[serde(default)]
    organization_id: String,
    #[serde(default)]
    provisioners: Vec<String>,
    #[serde(default)]
    tags: Value,
}

/// One `oauth2_apps.json` entry.
#[derive(Debug, Clone, Default, Deserialize)]
struct AppRow {
    #[serde(default)]
    name: String,
    #[serde(default)]
    callback_url: String,
    #[serde(default)]
    client_id: String,
}

/// One `notification_preferences.json` entry. Coder captures normally use
/// `template_name`; the UUID spellings are accepted for bundles whose capture
/// tooling already recorded a notification-template identifier.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
struct PrefRow {
    #[serde(default)]
    template_name: String,
    #[serde(default)]
    template_id: String,
    #[serde(default)]
    notification_template_id: String,
    #[serde(default)]
    disabled: bool,
}

impl PrefRow {
    fn identifier(&self) -> &str {
        if !self.template_name.is_empty() {
            &self.template_name
        } else if !self.notification_template_id.is_empty() {
            &self.notification_template_id
        } else {
            &self.template_id
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreferenceMapShape {
    Disabled,
    TemplateDisabledMap,
}

impl PreferenceMapShape {
    fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::TemplateDisabledMap => "template_disabled_map",
        }
    }
}

#[derive(Debug, Clone)]
struct UserPreferences {
    rows: Vec<PrefRow>,
    shape: PreferenceMapShape,
}

/// Normalize the daily-cron subset accepted by the target quiet-hours route.
/// Named Coder schedules and weekday-specific expressions are deliberately not
/// approximated: callers receive an error and retain the raw source value.
fn normalize_quiet_hours(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(String::new());
    }
    let mut parts: Vec<&str> = raw.split_whitespace().collect();
    let timezone = if let Some(zone) = parts.first().and_then(|part| part.strip_prefix("CRON_TZ="))
    {
        if zone.is_empty() {
            bail!("quiet-hours CRON_TZ prefix is empty");
        }
        parts.remove(0);
        zone
    } else {
        "UTC"
    };
    if parts.len() != 5 || parts[2..] != ["*", "*", "*"] {
        bail!("expected a daily cron with day-of-month, month, and day-of-week set to *");
    }
    let parse = |value: &str, maximum: u32, field: &str| -> Result<u32> {
        let parsed = value.parse::<u32>().with_context(|| {
            format!("quiet-hours {field} must be a whole number from 0 to {maximum}")
        })?;
        if parsed > maximum {
            bail!("quiet-hours {field} must be from 0 to {maximum}");
        }
        Ok(parsed)
    };
    let minute = parse(parts[0], 59, "minute")?;
    let hour = parse(parts[1], 23, "hour")?;
    Ok(format!("CRON_TZ={timezone} {minute} {hour} * * *"))
}

fn preference_map(value: &Value, field: &str) -> Result<BTreeMap<String, bool>> {
    serde_json::from_value(value.clone())
        .with_context(|| format!("notification preference {field} must be a string-to-bool map"))
}

/// Read both the row-array capture and the two preference map shapes accepted
/// by the target route. When both maps are present, `template_disabled_map`
/// wins, matching the existing notification route's merge semantics.
fn notification_preferences(bundle: &Bundle) -> Result<BTreeMap<String, UserPreferences>> {
    let Some(body) = bundle.capture("notification_preferences") else {
        return Ok(BTreeMap::new());
    };
    let object = body
        .as_object()
        .ok_or_else(|| anyhow!("capture api/notification_preferences.json is not a JSON object"))?;
    let mut out = BTreeMap::new();
    for (owner, value) in object {
        if let Value::Array(_) = value {
            let rows = serde_json::from_value(value.clone()).with_context(|| {
                format!("notification preferences for source user {owner} are unreadable")
            })?;
            out.insert(
                owner.clone(),
                UserPreferences {
                    rows,
                    shape: PreferenceMapShape::TemplateDisabledMap,
                },
            );
            continue;
        }
        let Value::Object(fields) = value else {
            bail!(
                "notification preferences for source user {owner} must be an array or map object"
            );
        };
        let disabled = fields.get("disabled");
        let template_disabled = fields.get("template_disabled_map");
        if disabled.is_none() && template_disabled.is_none() {
            bail!(
                "notification preferences for source user {owner} contain neither disabled nor template_disabled_map"
            );
        }
        let mut merged = disabled
            .map(|value| preference_map(value, "disabled"))
            .transpose()?
            .unwrap_or_default();
        if let Some(value) = template_disabled {
            merged.extend(preference_map(value, "template_disabled_map")?);
        }
        let rows = merged
            .into_iter()
            .map(|(template_name, disabled)| PrefRow {
                template_name,
                disabled,
                ..PrefRow::default()
            })
            .collect();
        out.insert(
            owner.clone(),
            UserPreferences {
                rows,
                shape: if template_disabled.is_some() {
                    PreferenceMapShape::TemplateDisabledMap
                } else {
                    PreferenceMapShape::Disabled
                },
            },
        );
    }
    Ok(out)
}

/// Templates plus per-version source-file pre-flight. A version whose
/// archive fails pre-flight refuses instead of being uploaded and
/// rejected mid-run.
fn plan_templates(
    bundle: &Bundle,
    org_names: &BTreeMap<&str, &str>,
    sel: &Selection,
    plan: &mut Plan,
) -> Result<()> {
    let templates: Vec<TemplateRow> = bundle.rows("templates", "templates")?;
    let versions: Vec<VersionRow> = bundle.rows("template_versions", "template_versions")?;
    let rich: BTreeMap<String, Vec<RichParamRow>> =
        bundle.map_rows("template_version_rich_parameters")?;
    for template in templates {
        let Some(org) = org_names.get(template.organization_id.as_str()).copied() else {
            plan.notes.push(format!(
                "template {} belongs to organization id {}, which the capture does not \
                 name; not imported",
                template.name, template.organization_id
            ));
            continue;
        };
        if !sel.selects_org(org) {
            continue;
        }
        let mut selected: Vec<&VersionRow> = versions
            .iter()
            .filter(|v| v.template_id == template.id)
            .collect();
        if matches!(sel.versions, TemplateVersionScope::Active) {
            selected.retain(|v| v.id == template.default_active_version_id);
        }
        selected.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        let mut notes = Vec::new();
        let mut importable = Vec::new();
        for version in &selected {
            if let Some(parameters) = rich.get(&version.id) {
                let names: Vec<String> = parameters
                    .iter()
                    .map(|p| {
                        if p.sensitive {
                            format!("{} (sensitive)", p.name)
                        } else {
                            p.name.clone()
                        }
                    })
                    .collect();
                notes.push(format!(
                    "version {} rich parameters need operator review after import: {}",
                    version.name,
                    names.join(", ")
                ));
            }
            if !version.job.status.is_empty() && version.job.status != "succeeded" {
                notes.push(format!(
                    "source import job for version {} ended {:?}: the captured template \
                     source may be incomplete",
                    version.name, version.job.status
                ));
            }
            let entity = format!("template {org}/{} version {}", template.name, version.name);
            let path = bundle.file_path(&version.job.file_id);
            if !path.is_file() {
                plan.refusals.push(Refusal {
                    phase: "templates".to_owned(),
                    entity,
                    reason: format!(
                        "source file {} is not bundled at files/{}.tar: spec 24 section 9.1 \
                         requires one capture run to export every template source",
                        version.job.file_id, version.job.file_id
                    ),
                    advice: "re-run the capture with template source export enabled".to_owned(),
                });
                continue;
            }
            match inspect_archive(&path) {
                ArchiveOutcome::Clean(0) => plan.refusals.push(Refusal {
                    phase: "templates".to_owned(),
                    entity,
                    reason: format!(
                        "source file {} carries no files the target validator accepts \
                         (allowlist: {}); importing it would create a version that cannot \
                         build",
                        version.job.file_id,
                        SOURCE_ALLOWLIST.join(", ")
                    ),
                    advice: format!(
                        "re-capture the template source contents into files/{}.tar",
                        version.job.file_id
                    ),
                }),
                ArchiveOutcome::Clean(_) => {
                    let transformed = fs::read(&path)
                        .with_context(|| format!("cannot read source archive {}", path.display()))
                        .and_then(|bytes| transform_archive(&bytes));
                    match transformed {
                        Ok(transformed) => {
                            if transformed.provider_rewrite {
                                notes.push(format!(
                                    "version {} uses the reviewed Coder-to-libredev provider transformation; unsupported constructs were refused before upload",
                                    version.name
                                ));
                            }
                            importable.push(json!({
                                "coder_version_id": version.id,
                                "coder_version": version.name,
                                "message": format!("import from coder version {}", version.name),
                                "file_id": version.job.file_id,
                                "archive_sha256": transformed.sha256,
                                "provider_rewrite": transformed.provider_rewrite,
                                "archived": version.archived,
                                "active": version.id == template.default_active_version_id,
                            }));
                        }
                        Err(error) => plan.refusals.push(Refusal {
                            phase: "templates".to_owned(),
                            entity: entity.clone(),
                            reason: format!(
                                "source file {} failed the reviewed Coder compatibility contract: {error:#}; no transformed archive was produced",
                                version.job.file_id
                            ),
                            advice: "remove the unsupported construct or rewrite it explicitly using the documented provider mapping, then re-run; original archive bytes will not be uploaded".to_owned(),
                        }),
                    }
                }
                ArchiveOutcome::Disallowed(violations) => plan.refusals.push(Refusal {
                    phase: "templates".to_owned(),
                    entity,
                    reason: format!(
                        "source file {} contains entries the target template validator \
                         rejects: {}; allowed extensions: {}",
                        version.job.file_id,
                        violations.join(", "),
                        SOURCE_ALLOWLIST.join(", ")
                    ),
                    advice: format!(
                        "remove those entries from files/{}.tar and re-run",
                        version.job.file_id
                    ),
                }),
                ArchiveOutcome::NotATar => plan.refusals.push(Refusal {
                    phase: "templates".to_owned(),
                    entity,
                    reason: format!(
                        "source file {} is not an uncompressed tar archive: the delivered \
                         target file ingest reads uncompressed tars (the same shape \
                         `templates push` uploads), while spec 24 section 3 assumes coder's \
                         source archives can be re-uploaded as-is; the archive conversion \
                         path is a spec-24 gap",
                        version.job.file_id
                    ),
                    advice: format!(
                        "extract and re-capture the source as an uncompressed tar at \
                         files/{}.tar, or land a target-side zip reader first",
                        version.job.file_id
                    ),
                }),
                ArchiveOutcome::Unreadable(message) => plan.refusals.push(Refusal {
                    phase: "templates".to_owned(),
                    entity,
                    reason: format!(
                        "source file {} cannot be inspected: {message}",
                        version.job.file_id
                    ),
                    advice: "re-capture the bundle on readable storage and re-run".to_owned(),
                }),
            }
        }
        if !template.user_acl.is_empty() || !template.group_acl.is_empty() {
            notes.push(format!(
                "template carries a user/group ACL ({} user, {} group entries): the target \
                 template create body has no ACL fields, so permission grants are reported \
                 as drift (spec 24 section 3)",
                template.user_acl.len(),
                template.group_acl.len()
            ));
        }
        if importable.is_empty() {
            if selected.is_empty() {
                plan.notes.push(format!(
                    "template {org}/{} has no captured versions to import",
                    template.name
                ));
            }
            continue;
        }
        plan.actions.push(Action {
            phase: "templates".to_owned(),
            kind: "template".to_owned(),
            key: format!("{org}/{}", template.name),
            org: Some(org.to_owned()),
            body: json!({
                "coder_id": template.id,
                "name": template.name,
                "display_name": template.display_name,
                "description": template.description,
                "icon": template.icon,
                "versions": importable,
                "user_acl": template.user_acl,
                "group_acl": template.group_acl,
            }),
            notes,
        });
    }
    Ok(())
}

/// Workspaces refuse at plan level: the spec requires stopped recreation
/// and the delivered target create always starts. Each refusal pairs with
/// a manual inventory row carrying the parameters to recreate with.
fn plan_workspace_refusals(bundle: &Bundle, plan: &mut Plan) -> Result<()> {
    let workspaces: Vec<WorkspaceRow> = bundle.rows("workspaces", "workspaces")?;
    let builds: Vec<BuildRow> = bundle.rows("workspace_builds", "builds")?;
    let build_params: BTreeMap<String, Vec<BuildParamRow>> =
        bundle.map_rows("workspace_build_parameters")?;
    let secrets: Vec<WorkspaceSecretRow> = bundle.rows("workspace_secrets", "secrets")?;
    for workspace in &workspaces {
        plan.refusals.push(Refusal {
            phase: "workspaces".to_owned(),
            entity: format!("workspace {}/{}", workspace.owner_username, workspace.name),
            reason: "spec 24 section 1 requires recreating workspaces stopped, but the \
                     delivered target API has no create-stopped call: POST \
                     /api/v1/workspaces always enqueues a start build, so importing would \
                     power on source-compute without operator consent"
                .to_owned(),
            advice: "recreate from the manual inventory row with `libredev workspaces \
                     create` once the source deployment is torn down; the create-stopped \
                     seam is tracked in HANDOFFS.md"
                .to_owned(),
        });
        let latest = builds
            .iter()
            .filter(|b| b.workspace_id == workspace.id)
            .max_by_key(|b| b.build_number);
        let mut parameters = serde_json::Map::new();
        if let Some(build) = latest {
            for p in build_params.get(&build.id).map_or(&[][..], Vec::as_slice) {
                parameters.insert(
                    p.name.clone(),
                    if p.sensitive {
                        Value::String("<sensitive: not captured>".to_owned())
                    } else {
                        Value::String(p.value.clone())
                    },
                );
            }
        }
        plan.manual.push(ManualRow {
            section: "workspaces".to_owned(),
            entity: format!("workspace {}/{}", workspace.owner_username, workspace.name),
            detail: json!({
                "owner": workspace.owner_username,
                "template": workspace.template_name,
                "autostart_schedule": workspace.autostart_schedule,
                "ttl_ms": workspace.ttl_ms,
                "last_build": latest.map(|b| b.build_number),
                "parameters": Value::Object(parameters),
            }),
            note: "recreate stopped under the owning user, review the schedule and TTL, \
                   and start deliberately"
                .to_owned(),
        });
    }
    for secret in &secrets {
        plan.manual.push(ManualRow {
            section: "workspace-secrets".to_owned(),
            entity: format!("workspace {} secret {}", secret.workspace_id, secret.name),
            detail: json!({
                "workspace_id": secret.workspace_id,
                "name": secret.name,
                "env_name": secret.env_name,
                "enabled": secret.enabled,
            }),
            note: "secret values never leave coder in exportable form and the target \
                   workspace route for this surface is not delivered; recreate the secret \
                   after the workspace is recreated (spec 24 section 8)"
                .to_owned(),
        });
    }
    Ok(())
}

/// The remaining spec 24 section 8 manual inventory plus the whole-system
/// refusals (audit and build states). Per-user notification preferences are
/// planned separately instead of being misreported as manual-only data.
fn plan_manual_sections(
    bundle: &Bundle,
    users: &[UserRow],
    org_names: &BTreeMap<&str, &str>,
    plan: &mut Plan,
) -> Result<()> {
    let user_names: BTreeMap<&str, &str> = users
        .iter()
        .map(|row| (row.id.as_str(), row.username.as_str()))
        .collect();
    let resolve = |id: &str| -> String { user_names.get(id).copied().unwrap_or(id).to_owned() };

    let user_secrets: BTreeMap<String, Vec<UserSecretRow>> = bundle.map_rows("user_secrets")?;
    for (owner, rows) in &user_secrets {
        for secret in rows {
            plan.manual.push(ManualRow {
                section: "user-secrets".to_owned(),
                entity: format!("user {} secret {}", resolve(owner), secret.name),
                detail: json!({
                    "owner": resolve(owner),
                    "name": secret.name,
                    "env_name": secret.env_name,
                    "enabled": secret.enabled,
                }),
                note: "user secret values are not exportable; owners recreate them in the \
                       target UI (spec 24 section 8)"
                    .to_owned(),
            });
        }
    }
    let keys: Vec<ApiKeyRow> = bundle.rows("api_keys", "keys")?;
    for key in &keys {
        plan.manual.push(ManualRow {
            section: "api-keys".to_owned(),
            entity: format!("api key {}/{}", resolve(&key.user_id), key.name),
            detail: json!({
                "owner": resolve(&key.user_id),
                "name": key.name,
                "scopes": key.scopes,
                "expires_at": key.expires_at,
            }),
            note: "token secrets are hashed at rest and cannot be carried; owners recreate \
                   with `libredev tokens create` (spec 24 section 8)"
                .to_owned(),
        });
    }
    let daemons: Vec<DaemonRow> = bundle.rows("provisioner_daemons", "daemons")?;
    for daemon in &daemons {
        let org = org_names
            .get(daemon.organization_id.as_str())
            .copied()
            .unwrap_or(&daemon.organization_id);
        plan.manual.push(ManualRow {
            section: "provisioner-daemons".to_owned(),
            entity: format!("provisioner daemon {org}/{}", daemon.name),
            detail: json!({
                "organization": org,
                "name": daemon.name,
                "provisioners": daemon.provisioners,
                "tags": daemon.tags,
            }),
            note: "daemon identity and credentials live with the daemon process; restart \
                   each daemon pointed at the target with `libredev provisioner daemon \
                   start` (spec 24 section 8)"
                .to_owned(),
        });
    }
    let apps: Vec<AppRow> = bundle.rows("oauth2_apps", "apps")?;
    for app in &apps {
        plan.manual.push(ManualRow {
            section: "oauth2-apps".to_owned(),
            entity: format!("oauth2 app {}", app.name),
            detail: json!({
                "name": app.name,
                "callback_url": app.callback_url,
                "client_id": app.client_id,
            }),
            note: "the OAuth2 client secret is not exportable; register the app on the \
                   target by hand and update the relying service (spec 24 section 8)"
                .to_owned(),
        });
    }

    if let Some(audit) = bundle.capture("audit") {
        let count = audit
            .get("entries")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        if count > 0 {
            plan.refusals.push(Refusal {
                phase: "audit".to_owned(),
                entity: format!("audit log ({count} entries)"),
                reason: "spec 24 (Uncovered): \"libredev-side ingestion API for historical \
                        audit rows do not exist yet; ingestion design is a separate spec\""
                    .to_owned(),
                advice: "keep the audit capture archive; ingest it once the ingestion spec \
                         lands"
                    .to_owned(),
            });
        }
    }
    if let Some(states) = bundle.capture("build_states") {
        let count = states.as_object().map_or(0, serde_json::Map::len);
        if count > 0 {
            plan.refusals.push(Refusal {
                phase: "build-states".to_owned(),
                entity: format!("terraform build states ({count} builds)"),
                reason: "spec 24 section 8.1: the importer never imports Terraform state; \
                        state stays with the source deployment"
                    .to_owned(),
                advice: "leave state in the retired deployment for the record; move it \
                         out-of-band only if the owning team accepts the risk"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

/// Outcome of applying one planned action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionStatus {
    /// The target row did not exist and was created.
    Created,
    /// The target row existed and differed; it was updated.
    Updated,
    /// The target row already matched; nothing was written.
    Skipped,
    /// Deployment policy prevented the write; this is reported separately from
    /// both a successful no-op and an authorization/storage failure.
    PolicySkipped,
}

impl ActionStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Updated => "updated",
            Self::Skipped => "skipped",
            Self::PolicySkipped => "policy-skipped",
        }
    }
}

/// One row of the coder-to-libredev mapping file. Reruns resolve natural
/// keys through these rows, so a second run converges instead of
/// duplicating.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MappingRow {
    /// `organization`, `user`, `member`, `group`, `template`,
    /// `template-version`.
    pub entity: String,
    /// Source (coder) id.
    pub coder_id: String,
    /// Target (libredev) id.
    pub libredev_id: String,
    /// Natural key (name/slug) used for list reconciliation.
    pub natural_key: String,
    /// Import phase that wrote the row.
    pub phase: String,
    /// `created`, `updated`, or `skipped` at last apply.
    pub status: String,
    /// Unix seconds when the row last changed.
    pub updated_at: i64,
    /// SHA-256 of the deterministic transformed archive already imported for
    /// this source version. Missing on mapping files written before the
    /// compatibility contract, which causes one safe reconciliation upload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_sha256: Option<String>,
}

/// The whole mapping file (`--mapping`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Mapping {
    /// Format tag so a wrong file fails loudly.
    #[serde(default = "default_mapping_format")]
    pub format: String,
    /// Rows, one per committed entity.
    #[serde(default)]
    pub rows: Vec<MappingRow>,
}

impl Default for Mapping {
    fn default() -> Self {
        Self {
            format: MAPPING_FORMAT.to_owned(),
            rows: Vec::new(),
        }
    }
}

fn default_mapping_format() -> String {
    MAPPING_FORMAT.to_owned()
}

/// `format` value of the mapping file.
pub const MAPPING_FORMAT: &str = "libredev-import/mapping/1";

impl Mapping {
    /// Load a mapping file; a missing file reads as empty (first run).
    ///
    /// # Errors
    ///
    /// Malformed JSON or a foreign `format` errors naming the path.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(path)
            .with_context(|| format!("cannot read mapping {}", path.display()))?;
        let mapping: Mapping = serde_json::from_str(&text)
            .with_context(|| format!("mapping {} is not valid JSON", path.display()))?;
        if mapping.format != MAPPING_FORMAT {
            bail!(
                "mapping {} declares format {:?}; expected {MAPPING_FORMAT}",
                path.display(),
                mapping.format
            );
        }
        Ok(mapping)
    }

    /// Target id recorded for one source id.
    #[must_use]
    pub fn id_for(&self, entity: &str, coder_id: &str) -> Option<&str> {
        self.rows
            .iter()
            .find(|row| row.entity == entity && row.coder_id == coder_id)
            .map(|row| row.libredev_id.as_str())
    }

    /// Target id recorded for one natural key (username, org name).
    #[must_use]
    pub fn id_by_key(&self, entity: &str, natural_key: &str) -> Option<&str> {
        self.rows
            .iter()
            .find(|row| row.entity == entity && row.natural_key == natural_key)
            .map(|row| row.libredev_id.as_str())
    }

    fn set_archive_hash(&mut self, entity: &str, coder_id: &str, hash: &str) {
        if let Some(row) = self
            .rows
            .iter_mut()
            .find(|row| row.entity == entity && row.coder_id == coder_id)
        {
            row.archive_sha256 = Some(hash.to_owned());
        }
    }

    fn set(
        &mut self,
        entity: &str,
        coder_id: &str,
        id: &str,
        key: &str,
        phase: &str,
        status: ActionStatus,
    ) {
        let row = MappingRow {
            entity: entity.to_owned(),
            coder_id: coder_id.to_owned(),
            libredev_id: id.to_owned(),
            natural_key: key.to_owned(),
            phase: phase.to_owned(),
            status: status.label().to_owned(),
            updated_at: now_epoch(),
            archive_sha256: None,
        };
        if let Some(existing) = self
            .rows
            .iter_mut()
            .find(|r| r.entity == row.entity && r.coder_id == row.coder_id)
        {
            *existing = row;
        } else {
            self.rows.push(row);
        }
    }
}

/// Whole-file write with create-parent and tmp+rename so an interrupted
/// run cannot leave a half-written mapping behind.
fn write_json_atomic(path: &Path, value: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    let text = serde_json::to_string_pretty(value)?;
    fs::write(&tmp, text).with_context(|| format!("cannot write {}", tmp.display()))?;
    fs::rename(&tmp, path)
        .with_context(|| format!("cannot rename {} to {}", tmp.display(), path.display()))?;
    Ok(())
}

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs().cast_signed())
}

/// Render a control-plane error envelope for the report.
fn api_error(context: &str, status: u16, body: &Value) -> anyhow::Error {
    let message = body
        .get("message")
        .and_then(Value::as_str)
        .or_else(|| body.get("detail").and_then(Value::as_str))
        .unwrap_or("request failed");
    anyhow!("{context}: HTTP {status}: {message}")
}

/// Rows of a list response under `key` (empty when absent).
fn items_of(body: &Value, key: &str) -> Vec<Value> {
    body.get(key)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn str_field(row: &Value, key: &str) -> String {
    row.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// String list out of a `Value` array.
fn str_list(body: &Value) -> Vec<String> {
    body.as_array().map_or_default(|items| {
        items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    })
}

/// Resolve every source preference before any target write. A source name (or
/// an already-target UUID) must identify exactly one live catalog row. Duplicate
/// source rows that resolve to conflicting states are also refused.
fn resolve_notification_map(
    rows: &[Value],
    catalog: &[Value],
    username: &str,
) -> Result<BTreeMap<String, bool>> {
    let mut resolved = BTreeMap::new();
    for row in rows {
        let identifiers: Vec<&str> = ["template_name", "notification_template_id", "template_id"]
            .iter()
            .filter_map(|field| {
                row.get(*field)
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
            })
            .collect();
        if identifiers.is_empty() {
            bail!("notification preference for {username} has no template identifier");
        }
        let mut target_ids = Vec::new();
        for identifier in identifiers {
            let matches: Vec<&Value> = catalog
                .iter()
                .filter(|candidate| {
                    str_field(candidate, "name") == identifier
                        || str_field(candidate, "id") == identifier
                })
                .collect();
            if matches.is_empty() {
                bail!(
                    "notification template {identifier:?} for {username} is unknown in the target catalog; no preferences were written"
                );
            }
            if matches.len() != 1 {
                let ids = matches
                    .iter()
                    .map(|row| str_field(row, "id"))
                    .collect::<Vec<_>>()
                    .join(", ");
                bail!(
                    "notification template {identifier:?} for {username} is ambiguous in the target catalog ({} matches: {ids}); no preferences were written",
                    matches.len()
                );
            }
            let target_id = str_field(matches[0], "id");
            uuid::Uuid::parse_str(&target_id).with_context(|| {
                format!(
                    "target notification template {identifier:?} has invalid UUID {target_id:?}"
                )
            })?;
            if !target_ids.contains(&target_id) {
                target_ids.push(target_id);
            }
        }
        if target_ids.len() != 1 {
            bail!(
                "source notification-template identifiers for {username} resolve to multiple target UUIDs ({}); no preferences were written",
                target_ids.join(", ")
            );
        }
        let target_id = target_ids.remove(0);
        let disabled = row
            .get("disabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                anyhow!("notification preference {target_id} has no boolean disabled value")
            })?;
        if let Some(previous) = resolved.insert(target_id.clone(), disabled)
            && previous != disabled
        {
            bail!(
                "source preferences for {username} map another identifier to target template {target_id} with conflicting disabled values; no preferences were written"
            );
        }
    }
    Ok(resolved)
}

/// Check the sparse desired map against a route response without treating
/// unrelated explicit preferences as drift.
fn preferences_match(body: &Value, desired: &BTreeMap<String, bool>) -> Result<bool> {
    let rows = body
        .as_array()
        .ok_or_else(|| anyhow!("notification-preference route returned a non-array response"))?;
    for (template_id, wanted) in desired {
        let mut matches = rows.iter().filter(|row| {
            str_field(row, "notification_template_id") == *template_id
                || (str_field(row, "notification_template_id").is_empty()
                    && str_field(row, "id") == *template_id)
        });
        let Some(row) = matches.next() else {
            return Ok(false);
        };
        if matches.next().is_some() {
            bail!("notification-preference route returned ambiguous rows for {template_id}");
        }
        let disabled = row
            .get("disabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                anyhow!("notification preference {template_id} has no boolean disabled value")
            })?;
        if disabled != *wanted {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Applies a plan against the live control plane (the write half of spec
/// 24 section 5). Each action reconciles by natural key first: exists and
/// equal skips, exists and differs updates, absent creates.
struct Executor<'a> {
    cp: &'a dyn ControlPlane,
    ctx: &'a Context,
    bundle: &'a Bundle,
    sel: &'a Selection,
    map: Mapping,
    out: &'a mut dyn Write,
    created: usize,
    updated: usize,
    skipped: usize,
    policy_skipped: usize,
    statuses: Vec<Value>,
    failures: Vec<Value>,
}

impl Executor<'_> {
    async fn get(&self, path: &str) -> Result<Value> {
        client::remote(self.cp, self.ctx, "GET", path, None).await
    }

    async fn request(&self, method: &str, path: &str, body: Option<Value>) -> Result<(u16, Value)> {
        self.cp
            .request_full(self.ctx, method, path, body)
            .await
            .map_err(Into::into)
    }

    /// Every page of `GET /api/v1/users` (keyset cursor via `after`).
    async fn all_users(&self) -> Result<Vec<Value>> {
        let mut items = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let path = match &cursor {
                Some(token) => format!("/api/v1/users?after={token}"),
                None => "/api/v1/users".to_owned(),
            };
            let body = self.get(&path).await?;
            items.extend(items_of(&body, "items"));
            match body.get("next_cursor").and_then(Value::as_str) {
                Some(token) if !token.is_empty() => cursor = Some(token.to_owned()),
                _ => return Ok(items),
            }
        }
    }

    /// Target organization id for a captured org name: mapping first,
    /// then the live list (covers `--entities` runs that skipped the
    /// organizations phase).
    async fn org_id(&mut self, org: &str) -> Result<String> {
        if let Some(id) = self.map.id_by_key("organization", org) {
            return Ok(id.to_owned());
        }
        let rows = items_of(&self.get("/api/v1/organizations").await?, "organizations");
        rows.iter()
            .find(|row| str_field(row, "name") == org)
            .map(|row| str_field(row, "id"))
            .ok_or_else(|| {
                anyhow!(
                    "organization {org} does not exist on the target: import the orgs \
                     phase first"
                )
            })
    }

    /// Commit one action's mapping row and refresh the file.
    fn commit(&mut self, a: &Action, entity: &str, id: &str, status: ActionStatus) -> Result<()> {
        let coder_id = str_field(&a.body, "coder_id");
        self.map
            .set(entity, &coder_id, id, &a.key, &a.phase, status);
        write_json_atomic(&self.sel.mapping, &serde_json::to_value(&self.map)?)
    }

    fn record(&mut self, a: &Action, id: &str, status: ActionStatus) {
        match status {
            ActionStatus::Created => self.created += 1,
            ActionStatus::Updated => self.updated += 1,
            ActionStatus::Skipped => self.skipped += 1,
            ActionStatus::PolicySkipped => self.policy_skipped += 1,
        }
        self.statuses.push(json!({
            "phase": a.phase, "kind": a.kind, "key": a.key,
            "libredev_id": id, "status": status.label(),
        }));
    }

    async fn apply_organization(&mut self, a: &Action) -> Result<(ActionStatus, String)> {
        let name = str_field(&a.body, "name");
        let rows = items_of(&self.get("/api/v1/organizations").await?, "organizations");
        if let Some(row) = rows.iter().find(|row| str_field(row, "name") == name) {
            let id = str_field(row, "id");
            let same = str_field(row, "display_name") == str_field(&a.body, "display_name")
                && str_field(row, "description") == str_field(&a.body, "description")
                && str_field(row, "icon") == str_field(&a.body, "icon");
            if same {
                return Ok((ActionStatus::Skipped, id));
            }
            let body = json!({
                "display_name": a.body["display_name"],
                "description": a.body["description"],
                "icon": a.body["icon"],
            });
            let (status, resp) = self
                .request("PATCH", &format!("/api/v1/organizations/{id}"), Some(body))
                .await?;
            if !ok_status(status) {
                return Err(api_error(
                    &format!("update organization {name}"),
                    status,
                    &resp,
                ));
            }
            return Ok((ActionStatus::Updated, id));
        }
        let body = json!({
            "name": name,
            "display_name": a.body["display_name"],
            "description": a.body["description"],
            "icon": a.body["icon"],
        });
        let (status, resp) = self
            .request("POST", "/api/v1/organizations", Some(body))
            .await?;
        if ok_status(status) {
            return Ok((ActionStatus::Created, str_field(&resp, "id")));
        }
        if status == 409 {
            // A concurrent create won; reconcile against the row that exists.
            let rows = items_of(&self.get("/api/v1/organizations").await?, "organizations");
            if let Some(row) = rows.iter().find(|row| str_field(row, "name") == name) {
                return Ok((ActionStatus::Skipped, str_field(row, "id")));
            }
        }
        Err(api_error(
            &format!("create organization {name}"),
            status,
            &resp,
        ))
    }

    async fn apply_user(&mut self, a: &Action) -> Result<(ActionStatus, String)> {
        let username = str_field(&a.body, "username");
        let users = self.all_users().await?;
        let existing = users
            .iter()
            .find(|row| str_field(row, "username") == username);
        let (id, row, mut status) = if let Some(row) = existing {
            (str_field(row, "id"), row.clone(), ActionStatus::Skipped)
        } else {
            let mut body = json!({
                "username": username,
                "email": a.body["email"],
                "name": a.body["name"],
                "status": a.body["status"],
            });
            let org_ids: Vec<String> = str_list(&a.body["organization_ids"])
                .into_iter()
                .filter_map(|coder_id| {
                    self.map
                        .id_for("organization", &coder_id)
                        .map(str::to_owned)
                })
                .collect();
            if !org_ids.is_empty() {
                body["organization_ids"] =
                    Value::Array(org_ids.into_iter().map(Value::String).collect::<Vec<_>>());
            }
            let (code, resp) = self.request("POST", "/api/v1/users", Some(body)).await?;
            if ok_status(code) {
                return Ok((ActionStatus::Created, str_field(&resp, "id")));
            }
            if code != 409 {
                return Err(api_error(&format!("create user {username}"), code, &resp));
            }
            // A concurrent create won. Reconcile the row that now exists instead
            // of failing the user action or skipping its settings.
            let users = self.all_users().await?;
            let mut matches = users
                .iter()
                .filter(|row| str_field(row, "username") == username);
            let row = matches.next().cloned().ok_or_else(|| {
                anyhow!("user {username} create returned 409 but reconciliation found no row")
            })?;
            if matches.next().is_some() {
                bail!("user {username} reconciliation found ambiguous duplicate rows");
            }
            (str_field(&row, "id"), row, ActionStatus::Skipped)
        };
        let want_name = str_field(&a.body, "name");
        let want_email = str_field(&a.body, "email");
        if (want_name.as_str(), want_email.as_str())
            != (
                str_field(&row, "name").as_str(),
                str_field(&row, "email").as_str(),
            )
        {
            let body = json!({ "name": want_name, "email": want_email });
            let (code, resp) = self
                .request("PATCH", &format!("/api/v1/users/{id}"), Some(body))
                .await?;
            if !ok_status(code) {
                return Err(api_error(&format!("update user {username}"), code, &resp));
            }
            status = ActionStatus::Updated;
        }
        if self.sync_user_roles(&id, &username, a, &row).await? {
            status = ActionStatus::Updated;
        }
        if self.sync_user_status(&id, &username, a, &row).await? {
            status = ActionStatus::Updated;
        }
        Ok((status, id))
    }

    /// Replace the site-scope role set when it differs.
    async fn sync_user_roles(
        &self,
        id: &str,
        username: &str,
        a: &Action,
        row: &Value,
    ) -> Result<bool> {
        let mut want = str_list(&a.body["roles"]);
        want.sort();
        let mut have: Vec<String> = items_of(&json!({"roles": row["roles"]}), "roles")
            .into_iter()
            .filter(|role| role.get("organization_id").is_none_or(Value::is_null))
            .map(|role| str_field(&role, "name"))
            .collect();
        have.sort();
        if want == have {
            return Ok(false);
        }
        let body = json!({ "roles": a.body["roles"] });
        let (code, resp) = self
            .request("PUT", &format!("/api/v1/users/{id}/roles"), Some(body))
            .await?;
        if !ok_status(code) {
            return Err(api_error(
                &format!("set roles for user {username}"),
                code,
                &resp,
            ));
        }
        Ok(true)
    }

    /// Bring the account status in line (activate, or suspend when the
    /// source had suspended it).
    async fn sync_user_status(
        &self,
        id: &str,
        username: &str,
        a: &Action,
        row: &Value,
    ) -> Result<bool> {
        let want = str_field(&a.body, "status");
        let have = str_field(row, "status");
        if want == have {
            return Ok(false);
        }
        let suspended = a.body["suspended"].as_bool().unwrap_or(false);
        let verb = if suspended {
            if have == "suspended" {
                return Ok(false);
            }
            "suspend"
        } else if want == "active" {
            "activate"
        } else {
            return Ok(false);
        };
        let (code, resp) = self
            .request("PUT", &format!("/api/v1/users/{id}/status/{verb}"), None)
            .await?;
        if !ok_status(code) {
            return Err(api_error(&format!("{verb} user {username}"), code, &resp));
        }
        Ok(true)
    }
}

impl Executor<'_> {
    async fn settings_user_id(&self, a: &Action) -> Result<String> {
        let username = str_field(&a.body, "username");
        let coder_id = str_field(&a.body, "coder_id");
        if let Some(id) = self.map.id_for("user", &coder_id) {
            return Ok(id.to_owned());
        }
        // The normal plan commits the user mapping first. Reconcile by the
        // unique username as a resume safeguard, but never guess when zero or
        // multiple rows match.
        let users = self.all_users().await?;
        let mut matches = users
            .iter()
            .filter(|row| str_field(row, "username") == username);
        let row = matches.next().ok_or_else(|| {
            anyhow!("user {username} has no target mapping after user reconciliation")
        })?;
        if matches.next().is_some() {
            bail!("user {username} target lookup is ambiguous");
        }
        Ok(str_field(row, "id"))
    }

    async fn apply_quiet_hours(&mut self, a: &Action) -> Result<(ActionStatus, String)> {
        let user_id = self.settings_user_id(a).await?;
        let username = str_field(&a.body, "username");
        let schedule = str_field(&a.body, "schedule");
        let path = format!("/api/v1/users/{username}/quiet-hours");
        let current = self.get(&path).await?;
        let user_can_set = current
            .get("user_can_set")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                anyhow!("quiet-hours response for {username} has no boolean user_can_set")
            })?;
        if !user_can_set {
            return Ok((ActionStatus::PolicySkipped, user_id));
        }
        let current_user_set = current
            .get("user_set")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                anyhow!("quiet-hours response for {username} has no boolean user_set")
            })?;
        let current_schedule = str_field(&current, "raw_schedule");
        let same = if schedule.is_empty() {
            !current_user_set
        } else {
            current_user_set && current_schedule == schedule
        };
        if same {
            return Ok((ActionStatus::Skipped, user_id));
        }
        let (code, response) = self
            .request("PUT", &path, Some(json!({ "schedule": schedule })))
            .await?;
        let policy_denied = code == 403
            && response
                .get("message")
                .or_else(|| response.get("detail"))
                .and_then(Value::as_str)
                .is_some_and(|message| message.contains("does not allow custom quiet hours"));
        if policy_denied {
            // Policy changed between the preflight read and the write. Require
            // both the specific server denial and a fresh policy read so an
            // RBAC 403 is never mislabeled as a policy-driven skip.
            let current = self.get(&path).await?;
            if current.get("user_can_set").and_then(Value::as_bool) == Some(false) {
                return Ok((ActionStatus::PolicySkipped, user_id));
            }
        }
        if !ok_status(code) {
            return Err(api_error(
                &format!("update quiet hours for {username}"),
                code,
                &response,
            ));
        }
        let response_user_set = response
            .get("user_set")
            .and_then(Value::as_bool)
            .ok_or_else(|| anyhow!("quiet-hours update for {username} has no boolean user_set"))?;
        let preserved = if schedule.is_empty() {
            !response_user_set
        } else {
            response_user_set && str_field(&response, "raw_schedule") == schedule
        };
        if !preserved {
            bail!(
                "target quiet-hours conflict for {username}: update response did not preserve {schedule:?}"
            );
        }
        Ok((ActionStatus::Updated, user_id))
    }

    async fn apply_notification_preferences(
        &mut self,
        a: &Action,
    ) -> Result<(ActionStatus, String)> {
        let user_id = self.settings_user_id(a).await?;
        let username = str_field(&a.body, "username");
        let rows = a.body["preferences"].as_array().ok_or_else(|| {
            anyhow!("notification-preference action for {username} has no row array")
        })?;
        let catalog_body = self.get("/api/v1/notifications/templates").await?;
        let catalog = catalog_body.as_array().ok_or_else(|| {
            anyhow!("notification template catalog returned a non-array response")
        })?;
        // Resolve the complete map first: an unknown, ambiguous, or conflicting
        // identifier must not leave a partially migrated preference set.
        let updates = resolve_notification_map(rows, catalog, &username)?;
        let path = format!("/api/v1/users/{username}/notifications/preferences");
        let current = self.get(&path).await?;
        if preferences_match(&current, &updates)? {
            return Ok((ActionStatus::Skipped, user_id));
        }
        let shape = a
            .body
            .get("map_shape")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                anyhow!("notification-preference action for {username} has no map shape")
            })?;
        if !matches!(shape, "disabled" | "template_disabled_map") {
            bail!(
                "notification-preference action for {username} has unsupported map shape {shape:?}"
            );
        }
        let mut body = json!({});
        body[shape] = serde_json::to_value(&updates)?;
        let (code, response) = self.request("PUT", &path, Some(body)).await?;
        if !ok_status(code) {
            return Err(api_error(
                &format!("update notification preferences for {username}"),
                code,
                &response,
            ));
        }
        if !preferences_match(&response, &updates)? {
            bail!(
                "target notification-preference conflict for {username}: update response did not preserve the resolved map"
            );
        }
        Ok((ActionStatus::Updated, user_id))
    }

    async fn apply_member(&mut self, a: &Action) -> Result<(ActionStatus, String)> {
        let org = a
            .org
            .as_deref()
            .ok_or_else(|| anyhow!("member action without an organization"))?;
        let org_id = self.org_id(org).await?;
        let username = str_field(&a.body, "username");
        let user_coder_id = str_field(&a.body, "user_coder_id");
        let user_id = self.map.id_for("user", &user_coder_id).ok_or_else(|| {
            anyhow!("user {username} has no mapping row: run the users phase before members")
        })?;
        let user_id = user_id.to_owned();
        let list_path = format!("/api/v1/organizations/{org_id}/members");
        let rows = items_of(&self.get(&list_path).await?, "members");
        let existing = rows.iter().find(|row| {
            row.get("user")
                .and_then(|user| user.get("id"))
                .and_then(Value::as_str)
                == Some(user_id.as_str())
                || row.get("id").and_then(Value::as_str) == Some(user_id.as_str())
        });
        let mut want = str_list(&a.body["roles"]);
        want.sort();
        if let Some(row) = existing {
            let mut have: Vec<String> = row["roles"].as_array().map_or_default(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            });
            have.sort();
            if want == have {
                return Ok((ActionStatus::Skipped, user_id));
            }
            let body = json!({ "roles": a.body["roles"] });
            let path = format!("/api/v1/organizations/{org_id}/members/{user_id}/roles");
            let (code, resp) = self.request("PUT", &path, Some(body)).await?;
            if !ok_status(code) {
                return Err(api_error(
                    &format!("set org roles for {org}/{username}"),
                    code,
                    &resp,
                ));
            }
            return Ok((ActionStatus::Updated, user_id));
        }
        let body = json!({ "user_id": user_id, "roles": a.body["roles"] });
        let (code, resp) = self.request("POST", &list_path, Some(body)).await?;
        if ok_status(code) {
            return Ok((ActionStatus::Created, user_id));
        }
        if code == 409 {
            return Ok((ActionStatus::Skipped, user_id));
        }
        Err(api_error(
            &format!("add {username} to organization {org}"),
            code,
            &resp,
        ))
    }

    async fn apply_group(&mut self, a: &Action) -> Result<(ActionStatus, String)> {
        let org = a
            .org
            .as_deref()
            .ok_or_else(|| anyhow!("group action without an organization"))?;
        let org_id = self.org_id(org).await?;
        let name = str_field(&a.body, "name");
        let list_path = format!("/api/v1/organizations/{org_id}/groups");
        let rows = items_of(&self.get(&list_path).await?, "groups");
        let find = |rows: &[Value]| {
            rows.iter()
                .find(|row| str_field(row, "name") == name)
                .map(|row| str_field(row, "id"))
        };
        let mut status = ActionStatus::Skipped;
        let group_id = if let Some(id) = find(&rows) {
            let row = rows
                .iter()
                .find(|row| str_field(row, "name") == name)
                .cloned()
                .unwrap_or(Value::Null);
            let want_quota = a.body["quota_allowance_credits"].as_i64().unwrap_or(0);
            let same = row["quota_allowance_credits"].as_i64().unwrap_or(0) == want_quota
                && str_field(&row, "display_name") == str_field(&a.body, "display_name")
                && str_field(&row, "avatar_url") == str_field(&a.body, "avatar_url");
            status = if same {
                ActionStatus::Skipped
            } else {
                let body = json!({
                    "display_name": a.body["display_name"],
                    "avatar_url": a.body["avatar_url"],
                    "quota_allowance_credits": a.body["quota_allowance_credits"],
                });
                let (code, resp) = self
                    .request("PATCH", &format!("/api/v1/groups/{id}"), Some(body))
                    .await?;
                if !ok_status(code) {
                    return Err(api_error(
                        &format!("update group {org}/{name}"),
                        code,
                        &resp,
                    ));
                }
                ActionStatus::Updated
            };
            id
        } else {
            let body = json!({
                "name": name,
                "display_name": a.body["display_name"],
                "avatar_url": a.body["avatar_url"],
                "quota_allowance_credits": a.body["quota_allowance_credits"],
            });
            let (code, resp) = self.request("POST", &list_path, Some(body)).await?;
            if code == 409 {
                let rows = items_of(&self.get(&list_path).await?, "groups");
                find(&rows).ok_or_else(|| {
                    anyhow!("group {org}/{name} exists but is missing from the group list")
                })?
            } else if !ok_status(code) {
                return Err(api_error(
                    &format!("create group {org}/{name}"),
                    code,
                    &resp,
                ));
            } else {
                status = ActionStatus::Created;
                str_field(&resp, "id")
            }
        };
        let mut want: Vec<String> = Vec::new();
        let mut unresolved = Vec::new();
        for username in str_list(&a.body["members"]) {
            match self.map.id_by_key("user", &username) {
                Some(id) => want.push(id.to_owned()),
                None => unresolved.push(username),
            }
        }
        if !unresolved.is_empty() {
            bail!(
                "group {org}/{name} references users the mapping does not know: {} (run the \
                 users phase first)",
                unresolved.join(", ")
            );
        }
        want.sort();
        let members = items_of(
            &self
                .get(&format!("/api/v1/groups/{group_id}/members"))
                .await?,
            "users",
        );
        let mut have: Vec<String> = members.iter().map(|row| str_field(row, "id")).collect();
        have.sort();
        if want != have {
            let (code, resp) = self
                .request(
                    "PUT",
                    &format!("/api/v1/groups/{group_id}/members"),
                    Some(json!({ "users": want })),
                )
                .await?;
            if !ok_status(code) {
                return Err(api_error(
                    &format!("replace members of group {org}/{name}"),
                    code,
                    &resp,
                ));
            }
            if status == ActionStatus::Skipped {
                status = ActionStatus::Updated;
            }
        }
        Ok((status, group_id))
    }

    async fn apply_template(&mut self, a: &Action) -> Result<(ActionStatus, String)> {
        let org = a
            .org
            .as_deref()
            .ok_or_else(|| anyhow!("template action without an organization"))?;
        let org_id = self.org_id(org).await?;
        let name = str_field(&a.body, "name");
        let list_path = format!("/api/v1/templates?organization={org_id}");
        let rows = items_of(&self.get(&list_path).await?, "items");
        let lookup = |rows: &[Value]| {
            rows.iter()
                .find(|row| str_field(row, "name") == name)
                .cloned()
                .map(|row| (str_field(&row, "id"), str_field(&row, "active_version_id")))
        };
        let mut any_created = false;
        let mut wrote = false;
        let (template_id, mut active_id) = if let Some(pair) = lookup(&rows) {
            pair
        } else {
            let body = json!({
                "name": name,
                "organization_name": org,
                "display_name": a.body["display_name"],
                "description": a.body["description"],
                "icon": a.body["icon"],
                "provisioner": "terraform",
            });
            let (code, resp) = self
                .request("POST", "/api/v1/templates", Some(body))
                .await?;
            if code == 409 {
                let rows = items_of(&self.get(&list_path).await?, "items");
                lookup(&rows).ok_or_else(|| {
                    anyhow!("template {org}/{name} exists but is missing from the list")
                })?
            } else if !ok_status(code) {
                return Err(api_error(
                    &format!("create template {org}/{name}"),
                    code,
                    &resp,
                ));
            } else {
                any_created = true;
                (str_field(&resp, "id"), String::new())
            }
        };
        let versions = items_of(&a.body, "versions");
        for version in &versions {
            let file_id = str_field(version, "file_id");
            let path = self.bundle.file_path(&file_id);
            let source = fs::read(&path)
                .with_context(|| format!("cannot read source archive {}", path.display()))?;
            // This is the only archive byte path to /api/v1/files. Recompute
            // the reviewed transformation and bind it to the offline plan so a
            // stale plan cannot upload different bytes.
            let transformed = transform_archive(&source)
                .with_context(|| format!("template compatibility refused {}", path.display()))?;
            let expected_hash = version["archive_sha256"].as_str().ok_or_else(|| {
                anyhow!("planned version {file_id} has no transformed archive hash")
            })?;
            if expected_hash != transformed.sha256 {
                bail!(
                    "planned archive hash {expected_hash} does not match deterministic transformation {}: {file_id}",
                    transformed.sha256
                );
            }
            let coder_version = str_field(version, "coder_version");
            let coder_version_id = str_field(version, "coder_version_id");
            let mapped = self
                .map
                .rows
                .iter()
                .find(|row| row.entity == "template-version" && row.coder_id == coder_version_id)
                .map(|row| (row.libredev_id.clone(), row.archive_sha256.clone()));
            let list = items_of(
                &self
                    .get(&format!("/api/v1/templates/{template_id}/versions"))
                    .await?,
                "items",
            );
            let reconciled = mapped.as_ref().and_then(|(id, hash)| {
                (hash.as_deref() == Some(transformed.sha256.as_str()))
                    .then(|| {
                        list.iter()
                            .find(|row| row["id"].as_str() == Some(id.as_str()))
                            .map(|row| str_field(row, "id"))
                    })
                    .flatten()
            });
            let (version_id, created) = if let Some(version_id) = reconciled {
                // Same mapping hash and same target version: do not upload or
                // create anything on an idempotent rerun.
                (version_id, false)
            } else {
                let (code, file) = self
                    .cp
                    .upload_file(
                        self.ctx,
                        "/api/v1/files",
                        "file",
                        "template.tar",
                        transformed.bytes,
                    )
                    .await?;
                if !ok_status(code) {
                    return Err(api_error(
                        &format!("upload template file {file_id}"),
                        code,
                        &file,
                    ));
                }
                let new_file_id = str_field(&file, "id");
                if let Some(row) = list
                    .iter()
                    .find(|row| row["source_file_id"].as_str() == Some(new_file_id.as_str()))
                {
                    (str_field(row, "id"), false)
                } else {
                    let body = json!({
                        "file_id": new_file_id,
                        "message": version["message"],
                    });
                    let (code, resp) = self
                        .request(
                            "POST",
                            &format!("/api/v1/templates/{template_id}/versions"),
                            Some(body),
                        )
                        .await?;
                    if !ok_status(code) {
                        return Err(api_error(
                            &format!("create version {org}/{name}@{coder_version}"),
                            code,
                            &resp,
                        ));
                    }
                    let resp =
                        crate::wait_for_template_version(self.cp, self.ctx, &template_id, &resp)
                            .await?;
                    (str_field(&resp, "id"), true)
                }
            };
            if version["active"].as_bool().unwrap_or(false) && active_id != version_id {
                let body = json!({ "version_id": version_id });
                let (code, resp) = self
                    .request(
                        "PUT",
                        &format!("/api/v1/templates/{template_id}/versions/active"),
                        Some(body),
                    )
                    .await?;
                if !ok_status(code) {
                    return Err(api_error(
                        &format!("activate version {org}/{name}@{coder_version}"),
                        code,
                        &resp,
                    ));
                }
                active_id = version_id.clone();
                wrote = true;
            }
            if created {
                any_created = true;
            }
            let mapping_changed = created
                || mapped.as_ref().is_none_or(|(id, hash)| {
                    id != &version_id || hash.as_deref() != Some(transformed.sha256.as_str())
                });
            if mapping_changed {
                self.map.set(
                    "template-version",
                    &coder_version_id,
                    &version_id,
                    &format!("{org}/{name}@{coder_version}"),
                    "templates",
                    if created {
                        ActionStatus::Created
                    } else {
                        ActionStatus::Skipped
                    },
                );
                self.map.set_archive_hash(
                    "template-version",
                    &coder_version_id,
                    &transformed.sha256,
                );
            }
        }
        write_json_atomic(&self.sel.mapping, &serde_json::to_value(&self.map)?)?;
        let status = if any_created {
            ActionStatus::Created
        } else if wrote {
            ActionStatus::Updated
        } else {
            ActionStatus::Skipped
        };
        Ok((status, template_id))
    }

    async fn apply(&mut self, a: &Action) -> Result<(ActionStatus, String)> {
        match a.kind.as_str() {
            "organization" => self.apply_organization(a).await,
            "user" => self.apply_user(a).await,
            "quiet-hours" => self.apply_quiet_hours(a).await,
            "notification-preferences" => self.apply_notification_preferences(a).await,
            "member" => self.apply_member(a).await,
            "group" => self.apply_group(a).await,
            "template" => self.apply_template(a).await,
            other => Err(anyhow!("importer bug: unknown action kind {other:?}")),
        }
    }

    async fn run(&mut self, plan: &Plan) -> Result<()> {
        let mut failures: Vec<Value> = Vec::new();
        for action in &plan.actions {
            let outcome = self.apply(action).await;
            match outcome {
                Ok((status, id)) => {
                    if !matches!(
                        action.kind.as_str(),
                        "quiet-hours" | "notification-preferences"
                    ) {
                        self.commit(action, &entity_for(action), &id, status)?;
                    }
                    self.record(action, &id, status);
                    writeln!(
                        self.out,
                        "{} [{}] {} {}",
                        status.label(),
                        action.phase,
                        action.kind,
                        action.key
                    )?;
                }
                Err(error) => {
                    let message = format!("{error:#}");
                    writeln!(
                        self.out,
                        "failed [{}] {} {}: {message}",
                        action.phase, action.kind, action.key
                    )?;
                    failures.push(json!({
                        "phase": action.phase, "kind": action.kind,
                        "key": action.key, "error": message,
                    }));
                    if !self.sel.continue_on_error {
                        self.statuses.push(json!({
                            "phase": "summary", "kind": "stop", "key": "continue-on-error",
                            "status": "skipped",
                            "error": "remaining actions skipped because --continue-on-error \
                                      is false",
                        }));
                        break;
                    }
                }
            }
        }
        self.statuses.extend(failures.iter().cloned());
        self.failures = failures;
        Ok(())
    }
}

/// Mapping entity name for a planned action kind.
fn entity_for(a: &Action) -> String {
    match a.kind.as_str() {
        "organization" => "organization".to_owned(),
        "user" => "user".to_owned(),
        "member" => "member".to_owned(),
        "group" => "group".to_owned(),
        "template" => "template".to_owned(),
        other => other.to_owned(),
    }
}

/// Print the plan, every refusal, and the manual inventory in a form an
/// operator can act on.
fn print_plan(plan: &Plan, sel: &Selection, out: &mut dyn Write) -> std::io::Result<()> {
    writeln!(
        out,
        "bundle {} (coder {}, captured {})",
        plan.bundle.source_url, plan.bundle.coder_version, plan.bundle.captured_at
    )?;
    writeln!(
        out,
        "plan: {} actions, {} refused, {} manual rows (entities: {}; organizations: {})",
        plan.actions.len(),
        plan.refusals.len(),
        plan.manual.len(),
        if sel.entities.names().is_empty() {
            "none".to_owned()
        } else {
            sel.entities.names().join(", ")
        },
        plan.organizations.join(", ")
    )?;
    for action in &plan.actions {
        writeln!(
            out,
            "action [{}] {} {}",
            action.phase, action.kind, action.key
        )?;
        for note in &action.notes {
            writeln!(out, "  note: {note}")?;
        }
    }
    for refusal in &plan.refusals {
        writeln!(
            out,
            "refused [{}] {}: {} Advice: {}",
            refusal.phase, refusal.entity, refusal.reason, refusal.advice
        )?;
    }
    for row in &plan.manual {
        writeln!(out, "manual [{}] {}", row.section, row.entity)?;
        writeln!(out, "  detail: {}", row.detail)?;
        writeln!(out, "  note: {}", row.note)?;
    }
    for note in &plan.notes {
        writeln!(out, "note: {note}")?;
    }
    Ok(())
}

/// The `migrate from-coder` verb: plan a captured bundle offline, then
/// (unless `--dry-run`) apply it against the target through the public
/// API, writing `plan.json`, `report.json`, and the mapping file into the
/// work directory.
///
/// # Errors
///
/// Missing `--source`, an unreadable bundle, an invalid selection, or
/// malformed mapping/plan IO. Individual action failures are reported in
/// the summary and surface as exit code 1, not as an `Err`.
pub async fn from_coder(
    args: &FromCoderArgs,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
) -> Result<i32> {
    let Some(source) = args
        .source
        .as_deref()
        .filter(|source| !source.trim().is_empty())
    else {
        bail!(
            "migrate from-coder requires --source <BUNDLE>: the live source-deployment \
             channel (--url/--token-env against the coder instance) is not implemented in \
             this build; the Coder importer reads a captured export bundle (spec 24 \
             section 2), see the bundle layout in this release's docs"
        );
    };
    if args.legacy_password_verifier
        || matches!(args.password_policy, PasswordPolicyChoice::LegacyVerify)
    {
        bail!(
            "migrate from-coder --password-policy legacy-verify is not implemented in this \
             build: coder password hashes are one-way (spec 24 section 1), the read-only \
             source database channel that could supply a legacy verifier is not wired, and \
             the target user API accepts plaintext only; accounts import without a \
             password and activate through the target reset flow"
        );
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let sel = Selection::from_args(args, &cwd)?;
    let bundle = load_bundle(Path::new(source))?;
    let plan = build_plan(&bundle, &sel)?;
    fs::create_dir_all(&sel.workdir)
        .with_context(|| format!("cannot create workdir {}", sel.workdir.display()))?;
    write_json_atomic(
        &sel.workdir.join("plan.json"),
        &serde_json::to_value(&plan)?,
    )?;
    writeln!(
        out,
        "wrote plan to {}",
        sel.workdir.join("plan.json").display()
    )?;
    print_plan(&plan, &sel, out)?;
    if sel.dry_run {
        writeln!(
            out,
            "dry run: no requests sent ({} planned actions await a live target)",
            plan.actions.len()
        )?;
        return Ok(0);
    }
    ctx.require_url()?;
    ctx.require_token()?;
    let mut exec = Executor {
        cp,
        ctx,
        bundle: &bundle,
        sel: &sel,
        map: Mapping::load(&sel.mapping)?,
        out,
        created: 0,
        updated: 0,
        skipped: 0,
        policy_skipped: 0,
        statuses: Vec::new(),
        failures: Vec::new(),
    };
    exec.run(&plan).await?;
    let report = json!({
        "bundle": plan.bundle,
        "planned": plan.actions.len(),
        "created": exec.created,
        "updated": exec.updated,
        "skipped": exec.skipped,
        "policy_skipped": exec.policy_skipped,
        "refused": plan.refusals.len(),
        "manual": plan.manual.len(),
        "failed": exec.failures.len(),
        "statuses": exec.statuses,
        "failures": exec.failures,
        "mapping": sel.mapping.display().to_string(),
    });
    write_json_atomic(&sel.workdir.join("report.json"), &report)?;
    // Snapshot the counters and release the executor's borrow of `out`
    // before writing the summary through it again.
    let (created, updated, skipped, policy_skipped, failed) = (
        exec.created,
        exec.updated,
        exec.skipped,
        exec.policy_skipped,
        exec.failures.len(),
    );
    drop(exec);
    writeln!(
        out,
        "summary: {created} created, {updated} updated, {skipped} skipped, {policy_skipped} policy-skipped, {} refused, \
         {} manual, {failed} failed",
        plan.refusals.len(),
        plan.manual.len(),
    )?;
    writeln!(
        out,
        "wrote report to {}",
        sel.workdir.join("report.json").display()
    )?;
    if failed == 0 { Ok(0) } else { Ok(1) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_credits_parse_and_legacy_durations_are_rejected() {
        assert_eq!(parse_credit_allowance("30"), Some(30));
        assert_eq!(parse_credit_allowance("0"), Some(0));
        assert_eq!(parse_credit_allowance(" 42 "), Some(42));
        for legacy in ["720h0m0s", "48h", "1h30m", "250ms", "1.5", "-1", "7d", ""] {
            assert_eq!(parse_credit_allowance(legacy), None, "accepted {legacy}");
        }
    }

    #[test]
    fn entities_selection_parses_or_refuses() {
        let both = Entities::parse("orgs, users").expect("valid list");
        assert!(both.orgs && both.users && !both.members);
        assert!(Entities::parse("all").expect("all").templates);
        let err = Entities::parse("orgs,widgets").unwrap_err().to_string();
        assert!(err.contains("widgets"), "{err}");
        assert!(err.contains("templates"), "{err}");
    }

    #[test]
    fn quiet_hours_are_normalized_without_approximating_named_schedules() {
        assert_eq!(
            normalize_quiet_hours(" 0 18 * * * ").unwrap(),
            "CRON_TZ=UTC 0 18 * * *"
        );
        assert_eq!(
            normalize_quiet_hours("CRON_TZ=Europe/Amsterdam 05 22 * * *").unwrap(),
            "CRON_TZ=Europe/Amsterdam 5 22 * * *"
        );
        for unsupported in [
            "weeknights",
            "CRON_TZ=UTC 0 18 * * 1-5",
            "CRON_TZ=UTC 60 18 * * *",
        ] {
            assert!(normalize_quiet_hours(unsupported).is_err(), "{unsupported}");
        }
    }

    #[test]
    fn notification_template_resolution_refuses_unknown_and_ambiguous_rows() {
        let rows = json!([{
            "template_name": "workspace-build-failed",
            "disabled": true
        }]);
        let rows = rows.as_array().unwrap();
        let one = json!([{
            "id": "01890a5c-45d7-7e89-8f3a-bcf4c924f40c",
            "name": "workspace-build-failed"
        }]);
        let resolved = resolve_notification_map(rows, one.as_array().unwrap(), "alice").unwrap();
        assert_eq!(
            resolved.get("01890a5c-45d7-7e89-8f3a-bcf4c924f40c"),
            Some(&true)
        );

        let unknown = json!([{
            "id": "01890a5c-45d7-7e89-8f3a-bcf4c924f40d",
            "name": "another-template"
        }]);
        let error = resolve_notification_map(rows, unknown.as_array().unwrap(), "alice")
            .unwrap_err()
            .to_string();
        assert!(error.contains("unknown"), "{error}");

        let ambiguous = json!([
            {
                "id": "01890a5c-45d7-7e89-8f3a-bcf4c924f40c",
                "name": "workspace-build-failed"
            },
            {
                "id": "01890a5c-45d7-7e89-8f3a-bcf4c924f40d",
                "name": "workspace-build-failed"
            }
        ]);
        let error = resolve_notification_map(rows, ambiguous.as_array().unwrap(), "alice")
            .unwrap_err()
            .to_string();
        assert!(error.contains("ambiguous"), "{error}");

        let conflicting = json!([{
            "template_name": "workspace-build-failed",
            "notification_template_id": "01890a5c-45d7-7e89-8f3a-bcf4c924f40d",
            "disabled": true
        }]);
        let catalog = json!([
            {
                "id": "01890a5c-45d7-7e89-8f3a-bcf4c924f40c",
                "name": "workspace-build-failed"
            },
            {
                "id": "01890a5c-45d7-7e89-8f3a-bcf4c924f40d",
                "name": "another-template"
            }
        ]);
        let error = resolve_notification_map(
            conflicting.as_array().unwrap(),
            catalog.as_array().unwrap(),
            "alice",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("multiple target UUIDs"), "{error}");
    }
}
