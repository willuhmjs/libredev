//! Build-input resolution and sensitive-value storage.
//!
//! The request contains overrides, not a complete provisioning input set.  This
//! module resolves those overrides against the immutable target version and the
//! preceding build before any rows are inserted.  In particular, an empty
//! request vector is not an instruction to erase the preceding effective set.
//!
//! Sensitive values are sealed with the deployment envelope keyring.  The
//! protobuf job still carries plaintext to the provisioner (which needs it),
//! but the durable build parameter/variable rows contain ciphertext and the
//! API has no value-returning projection for sensitive rows. Ephemeral values
//! are marked non-durable and are omitted from both durable tables.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use libredev_crypto::envelope::{Keyring, Purpose};
use libredev_proto::provisioner::v1 as pb;
use libredev_types::builds::Transition;
use libredev_types::templates::BuildParameter;
use prost::Message;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use sqlx::{Postgres, Row as _, Transaction};
use uuid::Uuid;

use crate::secrets::atrest;
use crate::secrets::error::SecretsError;

use super::enqueue::NewBuild;

const PARAMETER_TABLE: &str = "workspace_build_parameters";
const VARIABLE_TABLE: &str = "workspace_build_variables";

/// One effective value, with sensitivity coming from server-side schema/state
/// rather than from the caller.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ResolvedValue {
    pub name: String,
    pub value: String,
    pub sensitive: bool,
    /// Ephemeral inputs are provisioned for this build only.  They are marked
    /// here so the enqueue storage loop can omit them from durable input rows.
    pub ephemeral: bool,
}

impl fmt::Debug for ResolvedValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResolvedValue")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .field("sensitive", &self.sensitive)
            .field("ephemeral", &self.ephemeral)
            .finish()
    }
}

impl ResolvedValue {
    /// Whether this input belongs in the durable per-build input tables.
    /// Ephemeral values still travel in the current provisioner payload, but
    /// must never become the next build's inherited state.
    pub(crate) const fn is_durable(&self) -> bool {
        !self.ephemeral
    }
}

/// The complete input set for one enqueue operation.
#[derive(Debug, Default)]
pub(crate) struct ResolvedBuildInputs {
    pub parameters: Vec<ResolvedValue>,
    pub variables: Vec<ResolvedValue>,
    pub previous_parameters: Vec<ResolvedValue>,
}

struct RichSchema {
    name: String,
    sensitive: bool,
    mutable: bool,
    ephemeral: bool,
    default: Option<String>,
}

#[derive(Debug)]
struct PreviousBuild {
    id: Uuid,
    version_id: Uuid,
    template_id: Option<Uuid>,
}

#[derive(Default)]
struct ClassicVersion {
    schema: Vec<pb::TemplateVariable>,
    // Explicit import values and non-sensitive resolved values are kept
    // separate: resolved sensitive echoes are intentionally blank/redacted.
    values: BTreeMap<String, pb::VariableValue>,
}

fn db_error(context: &'static str, error: sqlx::Error) -> libredev_common::Error {
    libredev_common::Error::from_source(context, Box::new(error))
}

fn crypto_error(context: &'static str, error: SecretsError) -> libredev_common::Error {
    libredev_common::Error::from_source(context, Box::new(error))
}

fn validation(message: impl Into<String>) -> libredev_common::Error {
    libredev_common::Error::validation(message)
}

fn conflict(message: impl Into<String>) -> libredev_common::Error {
    libredev_common::Error::conflict(message)
}

fn no_keyring() -> libredev_common::Error {
    libredev_common::Error::unavailable(
        "Sensitive build inputs require the deployment envelope keyring; refusing to store or forward them without it.",
    )
}

/// Bind ciphertext to both the build and the input name.  The table's primary
/// key is composite, while the existing envelope helper accepts one row UUID;
/// this deterministic UUID supplies the missing name binding without putting
/// the name or value in logs.
fn storage_row_id(build_id: Uuid, name: &str) -> Uuid {
    let mut hasher = Sha256::new();
    hasher.update(build_id.as_bytes());
    hasher.update([0]);
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // RFC 4122-shaped deterministic identifier; uniqueness and AAD binding are
    // the properties needed here, not UUID version negotiation.
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

/// Encrypted/text representation ready for the two build-input tables.
pub(crate) struct StoredValue {
    pub value: String,
    pub key_version: i32,
}

pub(crate) fn seal_value(
    keyring: Option<&Keyring>,
    table: &str,
    build_id: Uuid,
    input: &ResolvedValue,
) -> Result<StoredValue, libredev_common::Error> {
    // Storage must fail closed if a caller forgets to filter ephemeral inputs.
    // The enqueue storage loop must filter before calling this function; keeping
    // this guard beside the write primitive prevents accidental persistence.
    if input.ephemeral {
        return Err(validation(
            "Ephemeral build inputs must not be written to durable parameter storage.",
        ));
    }
    if !input.sensitive {
        return Ok(StoredValue {
            value: input.value.clone(),
            key_version: 0,
        });
    }
    let keyring = keyring.ok_or_else(no_keyring)?;
    let (version, ciphertext) = atrest::seal(
        keyring,
        table,
        storage_row_id(build_id, &input.name),
        Purpose::WorkspaceSecret,
        input.value.as_bytes(),
    )
    .map_err(|error| crypto_error("seal build input", error))?;
    let key_version = atrest::version_column(version)
        .map_err(|error| crypto_error("encode build input key version", error))?;
    Ok(StoredValue {
        value: atrest::encode_workspace_text(version, &ciphertext),
        key_version,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn open_value(
    keyring: Option<&Keyring>,
    table: &str,
    build_id: Uuid,
    name: &str,
    value: &str,
    sensitive: bool,
    key_version: i32,
) -> Result<ResolvedValue, libredev_common::Error> {
    if !sensitive {
        // Never mistake an envelope for an ordinary legacy value.  This fails
        // closed instead of sending ciphertext to Terraform as a new value.
        if value.starts_with("ldv1.") {
            return Err(validation(
                "Encrypted build input is missing its sensitive marker.",
            ));
        }
        return Ok(ResolvedValue {
            name: name.to_owned(),
            value: value.to_owned(),
            sensitive: false,
            ephemeral: false,
        });
    }
    let keyring = keyring.ok_or_else(no_keyring)?;
    let (blob_version, ciphertext) = atrest::decode_workspace_text(value)
        .map_err(|error| crypto_error("decode build input envelope", error))?;
    atrest::check_key_version(key_version, blob_version)
        .map_err(|error| crypto_error("check build input key version", error))?;
    let plaintext = atrest::open(
        keyring,
        table,
        storage_row_id(build_id, name),
        Purpose::WorkspaceSecret,
        blob_version,
        &ciphertext,
    )
    .map_err(|error| crypto_error("open build input envelope", error))?;
    let value = String::from_utf8(plaintext)
        .map_err(|_| validation("Decrypted build input is not valid UTF-8."))?;
    Ok(ResolvedValue {
        name: name.to_owned(),
        value,
        sensitive: true,
        ephemeral: false,
    })
}

fn schema_flag(schema: &Value, name: &str, default: bool) -> bool {
    schema
        .get("x-libredev")
        .and_then(|extension| extension.get(name))
        .and_then(Value::as_bool)
        .or_else(|| schema.get(name).and_then(Value::as_bool))
        .unwrap_or(default)
}

fn schema_sensitive(schema: &Value) -> bool {
    schema_flag(schema, "sensitive", false)
}

fn schema_default(schema: &Value) -> Option<String> {
    let value = schema.get("default")?;
    Some(match value {
        Value::String(value) => value.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    })
}

fn explicit_parameters(
    inputs: &[BuildParameter],
) -> Result<BTreeMap<String, String>, libredev_common::Error> {
    let mut values = BTreeMap::new();
    for input in inputs {
        if values
            .insert(input.name.clone(), input.value.clone())
            .is_some()
        {
            return Err(validation(format!(
                "Duplicate rich parameter override `{}`.",
                input.name
            )));
        }
    }
    Ok(values)
}

async fn target_version(
    tx: &mut Transaction<'_, Postgres>,
    new: &NewBuild<'_>,
) -> Result<Uuid, libredev_common::Error> {
    let row = sqlx::query("SELECT template_id FROM template_versions WHERE id = $1")
        .bind(new.template_version_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| db_error("load target build version", error))?
        .ok_or_else(libredev_common::Error::not_found)?;
    let template_id: Option<Uuid> = row
        .try_get("template_id")
        .map_err(|error| db_error("decode target build version", error))?;
    if template_id != Some(new.template_id) {
        return Err(conflict(
            "The target template version does not belong to the workspace template; refusing cross-template build inputs.",
        ));
    }
    Ok(new.template_version_id)
}

fn require_same_template(
    previous_template_id: Option<Uuid>,
    target_template_id: Uuid,
) -> Result<(), libredev_common::Error> {
    if previous_template_id != Some(target_template_id) {
        return Err(conflict(
            "Previous build inputs belong to a different template; refusing cross-template inheritance.",
        ));
    }
    Ok(())
}

async fn previous_build(
    tx: &mut Transaction<'_, Postgres>,
    new: &NewBuild<'_>,
) -> Result<Option<PreviousBuild>, libredev_common::Error> {
    let row = sqlx::query(
        "SELECT b.id, b.template_version_id, tv.template_id
           FROM workspace_builds b
           LEFT JOIN template_versions tv ON tv.id = b.template_version_id
          WHERE b.workspace_id = $1 AND b.build_number < $2
          ORDER BY b.build_number DESC LIMIT 1",
    )
    .bind(new.workspace_id)
    .bind(new.build_number)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_error("load previous build for input continuity", error))?;
    row.map(|row| {
        Ok(PreviousBuild {
            id: row
                .try_get("id")
                .map_err(|error| db_error("decode previous build id", error))?,
            version_id: row
                .try_get("template_version_id")
                .map_err(|error| db_error("decode previous build version", error))?,
            template_id: row
                .try_get("template_id")
                .map_err(|error| db_error("decode previous build template", error))?,
        })
    })
    .transpose()
}

async fn rich_schemas(
    tx: &mut Transaction<'_, Postgres>,
    version_id: Uuid,
) -> Result<Vec<RichSchema>, libredev_common::Error> {
    let rows = sqlx::query(
        "SELECT name, schema FROM template_version_parameters
          WHERE template_version_id = $1 ORDER BY display_order, name",
    )
    .bind(version_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(|error| db_error("load rich parameter schema", error))?;
    rows.into_iter()
        .map(|row| {
            let name: String = row
                .try_get("name")
                .map_err(|error| db_error("decode rich parameter name", error))?;
            let schema: Value = row
                .try_get("schema")
                .map_err(|error| db_error("decode rich parameter schema", error))?;
            Ok(RichSchema {
                sensitive: schema_sensitive(&schema),
                // The provider's public schema defaults `mutable` to true.
                // Missing flags in older rows therefore must not make a
                // parameter unexpectedly immutable.
                mutable: schema_flag(&schema, "mutable", true),
                ephemeral: schema_flag(&schema, "ephemeral", false),
                default: schema_default(&schema),
                name,
            })
        })
        .collect()
}

async fn stored_parameters(
    tx: &mut Transaction<'_, Postgres>,
    keyring: Option<&Keyring>,
    build_id: Uuid,
) -> Result<Vec<ResolvedValue>, libredev_common::Error> {
    let rows = sqlx::query(
        "SELECT name, value, sensitive, key_version FROM workspace_build_parameters
          WHERE workspace_build_id = $1 ORDER BY name",
    )
    .bind(build_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(|error| db_error("load previous rich parameters", error))?;
    rows.into_iter()
        .map(|row| {
            let name: String = row
                .try_get("name")
                .map_err(|error| db_error("decode previous rich parameter name", error))?;
            let value: String = row
                .try_get("value")
                .map_err(|error| db_error("decode previous rich parameter value", error))?;
            let sensitive: bool = row
                .try_get("sensitive")
                .map_err(|error| db_error("decode previous rich parameter sensitivity", error))?;
            let key_version: i32 = row
                .try_get("key_version")
                .map_err(|error| db_error("decode previous rich parameter key version", error))?;
            open_value(
                keyring,
                PARAMETER_TABLE,
                build_id,
                &name,
                &value,
                sensitive,
                key_version,
            )
        })
        .collect()
}

async fn stored_variables(
    tx: &mut Transaction<'_, Postgres>,
    keyring: Option<&Keyring>,
    build_id: Uuid,
) -> Result<Vec<ResolvedValue>, libredev_common::Error> {
    let rows = sqlx::query(
        "SELECT name, value, sensitive, key_version FROM workspace_build_variables
          WHERE workspace_build_id = $1 ORDER BY name",
    )
    .bind(build_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(|error| db_error("load previous classic variables", error))?;
    rows.into_iter()
        .map(|row| {
            let name: String = row
                .try_get("name")
                .map_err(|error| db_error("decode previous classic variable name", error))?;
            let value: String = row
                .try_get("value")
                .map_err(|error| db_error("decode previous classic variable value", error))?;
            let sensitive: bool = row
                .try_get("sensitive")
                .map_err(|error| db_error("decode previous classic variable sensitivity", error))?;
            let key_version: i32 = row
                .try_get("key_version")
                .map_err(|error| db_error("decode previous classic variable key version", error))?;
            open_value(
                keyring,
                VARIABLE_TABLE,
                build_id,
                &name,
                &value,
                sensitive,
                key_version,
            )
        })
        .collect()
}

/// Decode the length-delimited prost sequence used by provisionerd's schema
/// columns.  This mirrors the template store's wire format without taking a
/// pool outside the enqueue transaction.
fn decode_messages<T: Message + Default>(
    mut bytes: &[u8],
) -> Result<Vec<T>, libredev_common::Error> {
    let mut messages = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            return Err(validation("Truncated stored provisioner schema message."));
        }
        let length = u32::from_be_bytes(bytes[..4].try_into().expect("four bytes")) as usize;
        bytes = &bytes[4..];
        if bytes.len() < length {
            return Err(validation("Truncated stored provisioner schema value."));
        }
        messages.push(T::decode(&bytes[..length]).map_err(|error| {
            libredev_common::Error::from_source("decode stored provisioner schema", Box::new(error))
        })?);
        bytes = &bytes[length..];
    }
    Ok(messages)
}

async fn classic_version(
    tx: &mut Transaction<'_, Postgres>,
    version_id: Uuid,
) -> Result<ClassicVersion, libredev_common::Error> {
    let row = sqlx::query(
        "SELECT j.payload, j.template_variables, j.resolved_values, j.resolved_values_set
           FROM template_versions v
           JOIN provisioner_jobs j ON j.id = v.import_job_id
          WHERE v.id = $1 AND j.job_type = 'template_version_import'",
    )
    .bind(version_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_error("load classic variable schema", error))?;
    let Some(row) = row else {
        return Ok(ClassicVersion::default());
    };
    let payload: Vec<u8> = row
        .try_get("payload")
        .map_err(|error| db_error("decode classic import payload", error))?;
    let schema: Vec<u8> = row
        .try_get("template_variables")
        .map_err(|error| db_error("decode classic variable schema", error))?;
    let resolved: Vec<u8> = row
        .try_get("resolved_values")
        .map_err(|error| db_error("decode resolved classic values", error))?;
    let resolved_set: bool = row
        .try_get("resolved_values_set")
        .map_err(|error| db_error("decode resolved classic marker", error))?;
    let import = pb::TemplateImportJob::decode(payload.as_slice()).map_err(|error| {
        libredev_common::Error::from_source("decode classic import job", Box::new(error))
    })?;
    let mut values: BTreeMap<String, pb::VariableValue> = import
        .user_variable_values
        .into_iter()
        .map(|value| (value.name.clone(), value))
        .collect();
    if resolved_set {
        for value in decode_messages::<pb::VariableValue>(&resolved)? {
            // Sensitive resolved echoes are redacted by provisionerd.  Never
            // let an empty/redacted echo replace the explicit import value.
            if !value.sensitive {
                values.insert(value.name.clone(), value);
            }
        }
    }
    Ok(ClassicVersion {
        schema: decode_messages::<pb::TemplateVariable>(&schema)?,
        values,
    })
}

fn value_map(values: Vec<ResolvedValue>) -> BTreeMap<String, ResolvedValue> {
    values
        .into_iter()
        .map(|value| (value.name.clone(), value))
        .collect()
}

fn resolve_rich(
    transition: Transition,
    schemas: &[RichSchema],
    explicit: &BTreeMap<String, String>,
    previous: &[ResolvedValue],
    inherit_previous: bool,
    same_version: bool,
) -> Result<Vec<ResolvedValue>, libredev_common::Error> {
    let schema_by_name: BTreeMap<&str, &RichSchema> = schemas
        .iter()
        .map(|schema| (schema.name.as_str(), schema))
        .collect();
    if !schemas.is_empty()
        && let Some(name) = explicit
            .keys()
            .find(|name| !schema_by_name.contains_key(name.as_str()))
    {
        return Err(validation(format!(
            "Rich parameter `{name}` is not present in the target version schema."
        )));
    }
    for schema in schemas {
        if schema.ephemeral && !schema.mutable {
            return Err(validation(format!(
                "Rich parameter `{}` cannot be both immutable and ephemeral.",
                schema.name
            )));
        }
        // This is also enforced by the Terraform provider.  Repeating the
        // invariant at the trust boundary prevents an old or hand-written
        // schema row from silently dropping an ephemeral input.
        if schema.ephemeral && schema.default.is_none() {
            return Err(validation(format!(
                "Ephemeral rich parameter `{}` requires a schema default.",
                schema.name
            )));
        }
    }
    let previous_by_name = value_map(previous.to_vec());
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();
    let mut remember = |name: &str| {
        if seen.insert(name.to_owned()) {
            names.push(name.to_owned());
        }
    };
    for schema in schemas {
        remember(&schema.name);
    }
    for name in explicit.keys() {
        remember(name);
    }
    // Stop/delete retains prior values omitted by an alternate version/schema,
    // as Coder does, so destroy still has its complete input context.  A start
    // never blindly carries removed names into a different version.
    if inherit_previous && (same_version || transition != Transition::Start) {
        for name in previous_by_name.keys() {
            remember(name);
        }
    }

    let mut resolved = Vec::new();
    for name in names {
        let schema = schema_by_name.get(name.as_str()).copied();
        let previous_value = previous_by_name.get(&name);
        let explicit_value = explicit.get(&name);
        let schema_ephemeral = schema.is_some_and(|schema| schema.ephemeral);
        let previous_ephemeral = previous_value.is_some_and(|value| value.ephemeral);

        if let (Some(schema), Some(previous_value), Some(explicit_value)) =
            (schema, previous_value, explicit_value)
            && !schema.mutable
            && previous_value.value != *explicit_value
        {
            return Err(conflict(format!(
                "Rich parameter `{name}` is immutable; its previous effective value cannot be changed."
            )));
        }

        // An ephemeral declaration always re-resolves from this request or
        // its schema default.  A previous ephemeral value is never a fallback,
        // even when an older row somehow survived the migration.
        let can_inherit = inherit_previous
            && !schema_ephemeral
            && !previous_ephemeral
            && (same_version || schema.is_some() || transition != Transition::Start);
        let selected = if let Some(value) = explicit_value {
            Some(ResolvedValue {
                name: name.clone(),
                value: value.clone(),
                sensitive: schema.is_some_and(|schema| schema.sensitive)
                    || previous_value.is_some_and(|value| value.sensitive),
                ephemeral: schema_ephemeral || previous_ephemeral,
            })
        } else if can_inherit && let Some(value) = previous_value {
            Some(ResolvedValue {
                name: name.clone(),
                value: value.value.clone(),
                sensitive: value.sensitive || schema.is_some_and(|schema| schema.sensitive),
                ephemeral: false,
            })
        } else if let Some(default) = schema.and_then(|schema| schema.default.as_ref()) {
            Some(ResolvedValue {
                name: name.clone(),
                value: default.clone(),
                sensitive: schema.is_some_and(|schema| schema.sensitive)
                    || previous_value.is_some_and(|value| value.sensitive),
                ephemeral: schema_ephemeral,
            })
        } else {
            None
        };
        if let Some(value) = selected {
            resolved.push(value);
        }
    }
    Ok(resolved)
}

fn resolve_classic(
    version: &ClassicVersion,
    previous: &[ResolvedValue],
    inherit_previous: bool,
    overrides: Option<&BTreeMap<String, String>>,
) -> Result<Vec<ResolvedValue>, libredev_common::Error> {
    let overrides = overrides.cloned().unwrap_or_default();
    let schema_by_name: BTreeMap<&str, &pb::TemplateVariable> = version
        .schema
        .iter()
        .map(|schema| (schema.name.as_str(), schema))
        .collect();
    if !version.schema.is_empty()
        && let Some(name) = overrides
            .keys()
            .find(|name| !schema_by_name.contains_key(name.as_str()))
    {
        return Err(validation(format!(
            "Classic variable `{name}` is not present in the target version schema."
        )));
    }
    let previous_by_name = value_map(previous.to_vec());
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();
    let mut remember = |name: &str| {
        if seen.insert(name.to_owned()) {
            names.push(name.to_owned());
        }
    };
    for schema in &version.schema {
        remember(&schema.name);
    }
    if inherit_previous {
        for name in previous_by_name.keys() {
            remember(name);
        }
    }
    for name in version.values.keys() {
        if version.schema.is_empty() || schema_by_name.contains_key(name.as_str()) {
            remember(name);
        }
    }
    for name in overrides.keys() {
        remember(name);
    }

    let mut resolved = Vec::new();
    for name in names {
        let schema = schema_by_name.get(name.as_str()).copied();
        let previous_value = previous_by_name.get(&name);
        let base_value = version.values.get(&name);
        let schema_ephemeral = schema.is_some_and(|schema| schema.ephemeral);
        let previous_ephemeral = previous_value.is_some_and(|value| value.ephemeral);
        let selected = if let Some(value) = overrides.get(&name) {
            Some(ResolvedValue {
                name: name.clone(),
                value: value.clone(),
                sensitive: schema.is_some_and(|schema| schema.sensitive)
                    || previous_value.is_some_and(|value| value.sensitive)
                    || base_value.is_some_and(|value| value.sensitive),
                ephemeral: schema_ephemeral || previous_ephemeral,
            })
        } else if inherit_previous
            && !schema_ephemeral
            && !previous_ephemeral
            && let Some(value) = previous_value
        {
            Some(ResolvedValue {
                name: name.clone(),
                value: value.value.clone(),
                sensitive: value.sensitive || schema.is_some_and(|schema| schema.sensitive),
                ephemeral: false,
            })
        } else if let Some(value) = base_value {
            Some(ResolvedValue {
                name: name.clone(),
                value: value.value.clone(),
                sensitive: value.sensitive
                    || schema.is_some_and(|schema| schema.sensitive)
                    || previous_value.is_some_and(|previous| previous.sensitive),
                ephemeral: schema_ephemeral,
            })
        } else if let Some(schema) = schema {
            (!schema.default_value.is_empty() || schema.required).then(|| ResolvedValue {
                name: name.clone(),
                value: schema.default_value.clone(),
                sensitive: schema.sensitive || previous_value.is_some_and(|value| value.sensitive),
                ephemeral: schema.ephemeral,
            })
        } else {
            None
        };
        if let Some(value) = selected {
            resolved.push(value);
        }
    }
    Ok(resolved)
}

/// Resolve all current and previous values before the caller inserts anything.
/// `variable_overrides` is `None` for older callers and for plain CLI commands;
/// an empty map has the same meaning, while individual entries always win.
pub(crate) async fn resolve_build_inputs(
    tx: &mut Transaction<'_, Postgres>,
    new: &NewBuild<'_>,
    keyring: Option<&Keyring>,
    variable_overrides: Option<&BTreeMap<String, String>>,
) -> Result<ResolvedBuildInputs, libredev_common::Error> {
    target_version(tx, new).await?;
    let previous = previous_build(tx, new).await?;
    let schemas = rich_schemas(tx, new.template_version_id).await?;
    let explicit = explicit_parameters(new.parameters)?;

    let mut previous_parameters = Vec::new();
    let mut previous_variables = Vec::new();
    let mut same_template = false;
    let mut same_version = false;
    if let Some(previous_build) = previous.as_ref() {
        same_template = previous_build.template_id == Some(new.template_id);
        require_same_template(previous_build.template_id, new.template_id)?;
        same_version = previous_build.version_id == new.template_version_id;
        previous_parameters = stored_parameters(tx, keyring, previous_build.id).await?;
        previous_variables = stored_variables(tx, keyring, previous_build.id).await?;

        // Sensitivity and ephemerality are properties of the schema that
        // produced the previous row, not of the target version.  In particular,
        // do not let a newly-sensitive target schema rewrite the meaning of
        // `previous_parameter_values`.
        let previous_schemas = rich_schemas(tx, previous_build.version_id).await?;
        for value in &mut previous_parameters {
            if let Some(schema) = previous_schemas
                .iter()
                .find(|schema| schema.name == value.name)
            {
                value.sensitive |= schema.sensitive;
                value.ephemeral = schema.ephemeral;
            }
        }
        let previous_classic = classic_version(tx, previous_build.version_id).await?;
        // Pre-0019 builds have no variable rows.  Only a same-version fallback
        // is safe; a different version must use its own immutable schema.
        if previous_variables.is_empty() && same_version {
            previous_variables = resolve_classic(&previous_classic, &[], false, None)?;
        }
        for value in &mut previous_variables {
            if let Some(schema) = previous_classic
                .schema
                .iter()
                .find(|schema| schema.name == value.name)
            {
                value.sensitive |= schema.sensitive;
                value.ephemeral = schema.ephemeral;
            }
        }
    }

    // Rich values may move between versions of the same template only when the
    // target schema can classify and filter them.  Schema-less version changes
    // start from explicit values/defaults instead of blindly copying secrets.
    let inherit_rich = same_template && (same_version || !schemas.is_empty());
    let parameters = resolve_rich(
        new.transition,
        &schemas,
        &explicit,
        &previous_parameters,
        inherit_rich,
        same_version,
    )?;

    // Classic variables are template-version settings.  They carry forward on
    // the same immutable version; an update uses the new version's own explicit
    // values/defaults, with request overrides applied last.
    let classic = classic_version(tx, new.template_version_id).await?;
    let variables = resolve_classic(
        &classic,
        &previous_variables,
        same_template && same_version,
        variable_overrides,
    )?;

    // Ephemeral values were never durable effective state.  Keep them in the
    // resolution input above only to suppress accidental inheritance, then
    // omit them from the previous-value provisioner context as well.
    let previous_parameters = previous_parameters
        .into_iter()
        .filter(|value| value.is_durable())
        .collect();

    Ok(ResolvedBuildInputs {
        parameters,
        variables,
        previous_parameters,
    })
}

/// Marker used only by the HTTP read projection.  It is deliberately not a
/// valid secret value and is never written back to a build-input row.
pub(crate) const REDACTED_PARAMETER_VALUE: &str = "<redacted>";

fn parameter_read_value(stored: &str, sensitive: bool) -> Result<String, libredev_common::Error> {
    if sensitive {
        return Ok(REDACTED_PARAMETER_VALUE.to_owned());
    }
    if stored.starts_with("ldv1.") {
        return Err(validation(
            "Encrypted build input is missing its sensitive marker.",
        ));
    }
    Ok(stored.to_owned())
}

impl super::BuildService {
    /// Authorized, value-redacted view of one build's durable rich inputs.
    ///
    /// Sensitive rows are projected without decrypting them.  Consequently a
    /// reader does not need the deployment keyring, while a malformed
    /// non-sensitive envelope is still rejected rather than disclosed as an
    /// ordinary value.  The same workspace/build authorization as `GET
    /// /builds/{id}` applies.
    pub(crate) async fn get_build_parameters(
        &self,
        auth: &crate::authn::AuthContext,
        build_id: Uuid,
    ) -> Result<Vec<BuildParameter>, libredev_common::Error> {
        self.authorized_build(auth, build_id).await?;
        let rows = sqlx::query(
            "SELECT p.name, p.value, p.sensitive, tvp.schema
               FROM workspace_build_parameters p
               LEFT JOIN workspace_builds b ON b.id = p.workspace_build_id
               LEFT JOIN template_version_parameters tvp
                 ON tvp.template_version_id = b.template_version_id
                AND tvp.name = p.name
              WHERE p.workspace_build_id = $1
                AND COALESCE(
                    (tvp.schema -> 'x-libredev' ->> 'ephemeral')::boolean,
                    (tvp.schema ->> 'ephemeral')::boolean,
                    false
                ) = false
              ORDER BY p.name",
        )
        .bind(build_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|error| db_error("load authorized build parameters", error))?;
        rows.into_iter()
            .map(|row| {
                let name: String = row
                    .try_get("name")
                    .map_err(|error| db_error("decode build parameter name", error))?;
                let stored: String = row
                    .try_get("value")
                    .map_err(|error| db_error("decode build parameter value", error))?;
                let stored_sensitive: bool = row
                    .try_get("sensitive")
                    .map_err(|error| db_error("decode build parameter sensitivity", error))?;
                let schema: Option<Value> = row
                    .try_get("schema")
                    .map_err(|error| db_error("decode build parameter schema", error))?;
                let sensitive = stored_sensitive || schema.as_ref().is_some_and(schema_sensitive);
                Ok(BuildParameter {
                    name,
                    value: parameter_read_value(&stored, sensitive)?,
                })
            })
            .collect()
    }
}

/// Handler for `GET /builds/{buildId}/parameters`.  The route registration
/// lives in `builds/mod.rs`; keeping the handler here makes the value-free
/// projection and its authorization reusable without spreading secret-handling
/// logic through the route module.
pub(crate) async fn get_build_parameters_handler(
    axum::extract::State(state): axum::extract::State<crate::AppState>,
    auth: crate::authn::AuthContext,
    axum::extract::Path(build_id): axum::extract::Path<Uuid>,
) -> Result<axum::response::Response, crate::ApiError> {
    use axum::response::IntoResponse as _;

    let service = super::BuildService::from_state(&state)?;
    let view = service.get_build_parameters(&auth, build_id).await?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        axum::Json(view),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(name: &str, value: &str, sensitive: bool) -> ResolvedValue {
        ResolvedValue {
            name: name.to_owned(),
            value: value.to_owned(),
            sensitive,
            ephemeral: false,
        }
    }

    #[test]
    fn explicit_values_win_and_previous_values_are_not_erased_by_empty_requests() {
        let schemas = vec![RichSchema {
            name: "region".to_owned(),
            sensitive: false,
            mutable: true,
            ephemeral: false,
            default: Some("us-east".to_owned()),
        }];
        let previous = vec![value("region", "eu-west", false)];
        let resolved = resolve_rich(
            Transition::Start,
            &schemas,
            &BTreeMap::new(),
            &previous,
            true,
            true,
        )
        .expect("inherit");
        assert_eq!(resolved, previous);

        let explicit = BTreeMap::from([("region".to_owned(), "mars".to_owned())]);
        let resolved = resolve_rich(
            Transition::Start,
            &schemas,
            &explicit,
            &previous,
            true,
            true,
        )
        .expect("override");
        assert_eq!(resolved[0].value, "mars");
    }

    #[test]
    fn target_schema_controls_sensitivity_on_version_update() {
        let schemas = vec![RichSchema {
            name: "token".to_owned(),
            sensitive: true,
            mutable: true,
            ephemeral: false,
            default: None,
        }];
        let previous = vec![value("token", "old", false)];
        let resolved = resolve_rich(
            Transition::Start,
            &schemas,
            &BTreeMap::new(),
            &previous,
            true,
            false,
        )
        .expect("same-template update");
        assert!(resolved[0].sensitive);
        assert_eq!(resolved[0].value, "old");
    }

    #[test]
    fn schema_less_version_change_does_not_blindly_inherit() {
        let previous = vec![value("legacy", "old", true)];
        let resolved = resolve_rich(
            Transition::Start,
            &[],
            &BTreeMap::new(),
            &previous,
            false,
            false,
        )
        .expect("no inheritance");
        assert!(resolved.is_empty());
    }

    #[test]
    fn overrides_cannot_downgrade_previously_sensitive_state() {
        let schemas = vec![RichSchema {
            name: "token".to_owned(),
            sensitive: false,
            mutable: true,
            ephemeral: false,
            default: None,
        }];
        let previous = vec![value("token", "old", true)];
        let explicit = BTreeMap::from([("token".to_owned(), "new".to_owned())]);
        let resolved = resolve_rich(
            Transition::Start,
            &schemas,
            &explicit,
            &previous,
            true,
            false,
        )
        .expect("override");
        assert!(resolved[0].sensitive);
    }

    #[test]
    fn stop_and_delete_keep_prior_values_needed_for_destroy() {
        let previous = vec![value("removed-in-new-version", "retained", true)];
        let schemas = vec![RichSchema {
            name: "current".to_owned(),
            sensitive: false,
            mutable: true,
            ephemeral: false,
            default: None,
        }];
        for transition in [Transition::Stop, Transition::Delete] {
            let resolved = resolve_rich(
                transition,
                &schemas,
                &BTreeMap::new(),
                &previous,
                true,
                false,
            )
            .expect("destroy context");
            assert_eq!(resolved, previous);
        }
    }

    #[test]
    fn sensitive_debug_and_storage_never_expose_plaintext() {
        let keyring = Keyring::new(1, [9_u8; 32]);
        let input = value("token", "do-not-print", true);
        assert!(!format!("{input:?}").contains("do-not-print"));
        let inputs = ResolvedBuildInputs {
            parameters: vec![input.clone()],
            variables: vec![input.clone()],
            previous_parameters: vec![input.clone()],
        };
        assert!(!format!("{inputs:?}").contains("do-not-print"));
        let build_id = Uuid::now_v7();
        let stored = seal_value(Some(&keyring), PARAMETER_TABLE, build_id, &input).expect("seal");
        assert!(!stored.value.contains("do-not-print"));
        assert_ne!(stored.key_version, 0);
        let opened = open_value(
            Some(&keyring),
            PARAMETER_TABLE,
            build_id,
            &input.name,
            &stored.value,
            true,
            stored.key_version,
        )
        .expect("open");
        assert_eq!(opened.value, input.value);
        assert!(
            open_value(
                Some(&keyring),
                PARAMETER_TABLE,
                build_id,
                "other-name",
                &stored.value,
                true,
                stored.key_version,
            )
            .is_err(),
            "ciphertext is bound to the input name"
        );
        assert!(
            seal_value(None, PARAMETER_TABLE, build_id, &input).is_err(),
            "a sensitive write without a keyring must fail closed"
        );
        assert!(
            open_value(
                None,
                PARAMETER_TABLE,
                build_id,
                &input.name,
                &stored.value,
                true,
                stored.key_version,
            )
            .is_err(),
            "a sensitive read without a keyring must fail closed"
        );
    }

    fn rich_schema(
        name: &str,
        mutable: bool,
        ephemeral: bool,
        default: Option<&str>,
    ) -> RichSchema {
        RichSchema {
            name: name.to_owned(),
            sensitive: false,
            mutable,
            ephemeral,
            default: default.map(str::to_owned),
        }
    }

    #[test]
    fn ephemeral_rich_values_are_reasked_and_never_durable() {
        let schemas = vec![
            rich_schema("region", true, false, Some("default-region")),
            rich_schema("nonce", true, true, Some("fresh-default")),
        ];
        let previous = vec![
            value("region", "old-region", false),
            ResolvedValue {
                name: "nonce".to_owned(),
                value: "old-secret".to_owned(),
                sensitive: true,
                ephemeral: true,
            },
        ];
        let resolved = resolve_rich(
            Transition::Start,
            &schemas,
            &BTreeMap::new(),
            &previous,
            true,
            true,
        )
        .expect("ephemeral default");
        assert_eq!(resolved[0].value, "old-region");
        assert_eq!(resolved[1].value, "fresh-default");
        assert!(resolved[1].ephemeral);
        assert!(!resolved[1].is_durable());
        assert!(
            !resolved[1].value.contains("old-secret"),
            "an ephemeral value must not be inherited"
        );

        let explicit = BTreeMap::from([("nonce".to_owned(), "fresh-explicit".to_owned())]);
        let resolved = resolve_rich(
            Transition::Start,
            &schemas,
            &explicit,
            &previous,
            true,
            true,
        )
        .expect("explicit ephemeral value");
        assert_eq!(resolved[1].value, "fresh-explicit");
        assert!(resolved[1].ephemeral);
        let inputs = ResolvedBuildInputs {
            parameters: resolved.clone(),
            variables: Vec::new(),
            previous_parameters: Vec::new(),
        };
        assert_eq!(
            inputs
                .parameters
                .iter()
                .filter(|value| value.is_durable())
                .count(),
            1
        );
        assert!(
            seal_value(None, PARAMETER_TABLE, Uuid::now_v7(), &resolved[1]).is_err(),
            "the storage boundary refuses ephemeral rows even without a keyring"
        );
    }

    #[test]
    fn immutable_changes_are_conflicts_but_mutable_changes_work() {
        let immutable = vec![rich_schema("region", false, false, None)];
        let previous = vec![value("region", "old", false)];
        let same = BTreeMap::from([("region".to_owned(), "old".to_owned())]);
        assert!(
            resolve_rich(Transition::Start, &immutable, &same, &previous, true, true,).is_ok(),
            "an unchanged immutable value is valid"
        );
        let changed = BTreeMap::from([("region".to_owned(), "new".to_owned())]);
        let error = resolve_rich(
            Transition::Start,
            &immutable,
            &changed,
            &previous,
            true,
            true,
        )
        .expect_err("immutable change must be rejected");
        assert!(error.to_string().contains("immutable"));

        let mutable = vec![rich_schema("region", true, false, None)];
        let resolved = resolve_rich(Transition::Start, &mutable, &changed, &previous, true, true)
            .expect("mutable override");
        assert_eq!(resolved[0].value, "new");
    }

    #[test]
    fn classic_values_inherit_and_override_without_persisting_ephemerals() {
        let version = ClassicVersion {
            schema: vec![
                pb::TemplateVariable {
                    name: "image".to_owned(),
                    default_value: "default-image".to_owned(),
                    ..Default::default()
                },
                pb::TemplateVariable {
                    name: "nonce".to_owned(),
                    default_value: "fresh-classic".to_owned(),
                    ephemeral: true,
                    ..Default::default()
                },
            ],
            values: BTreeMap::new(),
        };
        let previous = vec![
            value("image", "old-image", false),
            ResolvedValue {
                name: "nonce".to_owned(),
                value: "old-classic-secret".to_owned(),
                sensitive: true,
                ephemeral: true,
            },
        ];
        let inherited = resolve_classic(&version, &previous, true, None).expect("inherit");
        assert_eq!(inherited[0].value, "old-image");
        assert_eq!(inherited[1].value, "fresh-classic");
        assert!(inherited[1].ephemeral);
        assert!(!inherited[1].is_durable());

        let overrides = BTreeMap::from([("image".to_owned(), "new-image".to_owned())]);
        let overridden =
            resolve_classic(&version, &previous, true, Some(&overrides)).expect("classic override");
        assert_eq!(overridden[0].value, "new-image");
        assert_eq!(overridden[1].value, "fresh-classic");
    }

    #[test]
    fn schema_flags_are_read_from_the_server_side_schema() {
        let schema = serde_json::json!({
            "default": "default",
            "x-libredev": {
                "mutable": false,
                "ephemeral": true,
                "sensitive": true
            }
        });
        assert!(!schema_flag(&schema, "mutable", true));
        assert!(schema_flag(&schema, "ephemeral", false));
        assert!(schema_sensitive(&schema));
        assert_eq!(schema_default(&schema).as_deref(), Some("default"));
    }

    #[test]
    fn initial_explicit_values_win_and_cross_template_history_is_refused() {
        let schemas = vec![rich_schema("region", true, false, Some("default"))];
        let explicit = BTreeMap::from([("region".to_owned(), "explicit".to_owned())]);
        let resolved = resolve_rich(Transition::Start, &schemas, &explicit, &[], false, false)
            .expect("initial explicit value");
        assert_eq!(resolved[0].value, "explicit");

        let template = Uuid::now_v7();
        let other = Uuid::now_v7();
        assert!(require_same_template(Some(template), template).is_ok());
        assert!(require_same_template(None, template).is_err());
        assert!(require_same_template(Some(other), template).is_err());
    }

    #[test]
    fn read_projection_redacts_sensitive_values_and_rejects_mismarked_envelopes() {
        assert_eq!(
            parameter_read_value("ordinary", false).expect("ordinary value"),
            "ordinary"
        );
        assert_eq!(
            parameter_read_value("do-not-disclose", true).expect("redacted value"),
            REDACTED_PARAMETER_VALUE
        );
        assert!(
            parameter_read_value("ldv1.1.not-plaintext", false).is_err(),
            "an envelope must never be returned as an ordinary value"
        );
    }
}
