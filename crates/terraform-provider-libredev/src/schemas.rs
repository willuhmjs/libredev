//! Provider and resource schemas in tfplugin6 form (spec 20 section 5.5).
//!
//! Attribute names match what the bridge parses out of state `values`
//! (`libredev_provisioner_terraform::extract`): `id`, `token`, `os`, `arch`,
//! `env`, `instance_id`, `instance_type`, `startup_script(_timeout)`,
//! `shutdown_script`/`shutdown_timeout`, and `metadata` blocks. The
//! `type` bytes on each attribute are the JSON cty type encoding that
//! OpenTofu/Terraform expects.

use crate::proto as pb;

/// Managed resource type served by this provider.
pub const AGENT_TYPE: &str = "libredev_agent";

/// Offline attachment resources: instance joins, app tiles, and metadata
/// annotations (spec 20 section 5.5). They mint a `id` at apply, echo their
/// configuration, and never contact the control plane; the bridge reads them
/// back through `libredev_provisioner_terraform::extract` (`agent_id`,
/// `instance_id`, `resource_id`, `daily_cost`, `item`).
pub const AGENT_INSTANCE_TYPE: &str = "libredev_agent_instance";
/// See [`AGENT_INSTANCE_TYPE`].
pub const APP_TYPE: &str = "libredev_app";
/// See [`AGENT_INSTANCE_TYPE`].
pub const METADATA_TYPE: &str = "libredev_metadata";
/// `libredev_devcontainer`: links a parent agent to one devcontainer child
/// agent (spec 38 section 2). Implemented in [`crate::devcontainer`].
pub const DEVCONTAINER_TYPE: &str = "libredev_devcontainer";
/// `libredev_external_agent`: an agent that runs on a machine the template
/// does not create (physical host or pre-existing VM). Implemented in
/// [`crate::external_agent`].
pub const EXTERNAL_AGENT_TYPE: &str = "libredev_external_agent";
/// Offline lifecycle script declaration. The control plane executes the
/// extracted script; the provider only persists its configuration and id.
pub const SCRIPT_TYPE: &str = "libredev_script";
/// Offline environment-entry declaration with downstream merge semantics.
pub const ENV_TYPE: &str = "libredev_env";

/// Implemented data source types (spec 20 sections 3.3 and 5.5).
pub const WORKSPACE_TYPE: &str = "libredev_workspace";
/// See [`WORKSPACE_TYPE`].
pub const WORKSPACE_OWNER_TYPE: &str = "libredev_workspace_owner";
/// See [`WORKSPACE_TYPE`].
pub const PROVISIONER_TYPE: &str = "libredev_provisioner";
/// See [`WORKSPACE_TYPE`].
pub const PARAMETER_TYPE: &str = "libredev_parameter";
/// See [`WORKSPACE_TYPE`].
pub const WORKSPACE_PRESET_TYPE: &str = "libredev_workspace_preset";
/// See [`WORKSPACE_TYPE`]. Workspace tags are echoed from configuration.
pub const WORKSPACE_TAGS_TYPE: &str = "libredev_workspace_tags";
/// See [`WORKSPACE_TYPE`]. Script-order rules are echoed for extraction.
pub const SCRIPT_ORDER_TYPE: &str = "libredev_script_order";

/// Agent attributes in canonical state order (object keys are always
/// emitted complete and in this order; the `metadata` nested block is an
/// object key like any other).
pub const AGENT_ATTRIBUTES: &[&str] = &[
    "url",
    "instance_id",
    "instance_type",
    "os",
    "arch",
    "env",
    "display_apps",
    "startup_script",
    "startup_script_timeout",
    "shutdown_script",
    "shutdown_timeout",
    "id",
    "token",
    "init_script",
    "metadata",
];

/// Attributes of one `metadata` nested block, canonical order.
pub const AGENT_METADATA_ATTRIBUTES: &[&str] = &[
    "key",
    "display_name",
    "script",
    "timeout",
    "interval",
    "order",
];

/// `libredev_agent_instance` attributes, canonical state order.
pub const AGENT_INSTANCE_ATTRIBUTES: &[&str] = &["agent_id", "instance_id", "id"];

/// `libredev_app` attributes, canonical state order.
pub const APP_ATTRIBUTES: &[&str] = &[
    "agent_id",
    "display_name",
    "slug",
    "icon",
    "url",
    "command",
    "share",
    "subdomain",
    "external",
    "order",
    "group",
    "tooltip",
    "hidden",
    "open_in",
    "healthcheck",
    "id",
];

/// Attributes of one `healthcheck` nested block on an app, canonical state
/// order (the bridge reads them back through `extract::App`).
pub const APP_HEALTHCHECK_ATTRIBUTES: &[&str] = &["interval", "threshold", "path", "http_headers"];

/// `open_in` values accepted by `libredev_app`. `slim_window` is the
/// spec 16 canonical spelling; the historical kebab-case spelling is
/// accepted for author compatibility and normalized by the bridge.
pub const APP_OPEN_IN_VALUES: &[&str] = &["tab", "window", "slim_window", "slim-window"];

/// `libredev_metadata` attributes, canonical state order. Like `metadata` in
/// [`AGENT_ATTRIBUTES`], the `item` nested block is an object key like any
/// other and so belongs to the state list (the proto schema keeps it in
/// `block_types` only).
pub const METADATA_ATTRIBUTES: &[&str] =
    &["resource_id", "daily_cost", "icon", "hide", "id", "item"];

/// `libredev_devcontainer` attributes, canonical state order (spec 38
/// section 2). There is deliberately no token attribute: child credentials
/// are minted at runtime by the server, and templates never see child
/// secrets.
pub const DEVCONTAINER_ATTRIBUTES: &[&str] = &[
    "agent_id",
    "name",
    "workspace_folder",
    "config_path",
    "cpu_limit_milli",
    "memory_limit_mb",
    "gpu_ids",
    "id",
    "subagent_id",
    "subagent_name",
];

/// `libredev_external_agent` attributes, canonical state order. `auth`
/// selects the credential mechanism (`token` default, or `instance-id`);
/// `identity_provider` preserves the AWS/Azure/Google selector. `token` is
/// minted only for the token mechanism and is marked sensitive in the schema.
/// There is deliberately no startup/shutdown script or env
/// surface: the install command is the entire lifecycle (the bridge reads
/// these back through `libredev_provisioner_terraform::extract`).
pub const EXTERNAL_AGENT_ATTRIBUTES: &[&str] = &[
    "url",
    "os",
    "arch",
    "auth",
    "identity_provider",
    "instance_id",
    "id",
    "token",
    "init_script",
];

/// `libredev_script` attributes in canonical state order. `timeout` is whole
/// seconds, matching both the Coder source schema and the provisioner proto.
pub const SCRIPT_ATTRIBUTES: &[&str] = &[
    "agent_id",
    "display_name",
    "icon",
    "script",
    "run_on_start",
    "run_on_stop",
    "start_blocks_login",
    "log_path",
    "run_as",
    "timeout",
    "cron",
    "id",
];

/// `libredev_env` attributes in canonical state order.
pub const ENV_ATTRIBUTES: &[&str] = &["agent_id", "name", "value", "merge_strategy", "id"];

/// Attributes of one `libredev_metadata` `item` block, canonical order. The
/// bridge (`extract::decode_metadata`) reads `key`, `value`,
/// `display_name`/`label`, and `sensitive`.
pub const METADATA_ITEM_ATTRIBUTES: &[&str] =
    &["key", "display_name", "value", "sensitive", "order"];

/// Agent attributes whose value the provider mints at apply time. They are
/// unknown during create plans and force replacement when they change.
pub const AGENT_FORCE_NEW: &[&str] = &["id", "token"];

// cty type encodings as the CLI's `ctyjson.UnmarshalType` expects them:
// primitive names are lowercase (`"String"` makes OpenTofu's
// `plugin6/convert.ProtoToConfigSchema` panic with
// `invalid primitive type name "String"`).
const CTY_STRING: &str = "\"string\"";
const CTY_NUMBER: &str = "\"number\"";
const CTY_BOOL: &str = "\"bool\"";
const CTY_MAP_STRING: &str = "[\"map\",\"string\"]";
const CTY_LIST_STRING: &str = "[\"list\",\"string\"]";

/// Workspace data-source attributes in canonical state order.
pub const WORKSPACE_ATTRIBUTES: &[&str] = &[
    "id",
    "name",
    "transition",
    "start_count",
    "access_url",
    "access_port",
    "template_id",
    "template_name",
    "template_version",
    "is_prebuild",
    "is_prebuild_claim",
    "prebuild_count",
];

/// Workspace-owner data-source attributes in canonical state order
/// (`rbac_roles` is a nested block emitted after these).
pub const WORKSPACE_OWNER_ATTRIBUTES: &[&str] = &[
    "id",
    "name",
    "full_name",
    "email",
    "login_type",
    "ssh_public_key",
    "ssh_private_key",
    "session_token",
    "oidc_access_token",
    "groups",
];

/// Provisioner data-source attributes in canonical state order.
pub const PROVISIONER_ATTRIBUTES: &[&str] = &["id", "os", "arch"];

/// Parameter data-source attributes in canonical state order (`option` and
/// `validation` nested blocks are emitted after these).
pub const PARAMETER_ATTRIBUTES: &[&str] = &[
    "id",
    "name",
    "display_name",
    "description",
    "type",
    "form_type",
    "styling",
    "mutable",
    "default",
    "icon",
    "sensitive",
    "order",
    "ephemeral",
    "optional",
    "value",
];

/// Attributes of one `option` nested block, canonical order.
pub const PARAMETER_OPTION_ATTRIBUTES: &[&str] = &["name", "description", "value", "icon"];

/// Attributes of one `validation` nested block, canonical order.
pub const PARAMETER_VALIDATION_ATTRIBUTES: &[&str] = &[
    "min",
    "min_disabled",
    "max",
    "max_disabled",
    "monotonic",
    "regex",
    "error",
];

/// Preset data-source attributes in canonical state order (the `prebuild`
/// nested block is emitted after these). Declares one parameter bundle users
/// can pick at workspace-create time (spec 20 section 5.5).
pub const PRESET_ATTRIBUTES: &[&str] = &[
    "id",
    "name",
    "description",
    "icon",
    "default",
    "parameters",
    "last_run_at",
];

/// Attributes of one `prebuild` nested block on a preset, canonical order.
pub const PRESET_PREBUILD_ATTRIBUTES: &[&str] = &["instances", "expiration_policy", "scheduling"];

/// `libredev_workspace_tags` attributes in canonical state order.
pub const WORKSPACE_TAGS_ATTRIBUTES: &[&str] = &["id", "tags"];

/// `libredev_script_order` attributes in canonical state order (`rule` is a
/// nested block and is appended by the data-source read).
pub const SCRIPT_ORDER_ATTRIBUTES: &[&str] = &["id"];

/// Attributes of one script-order `rule` block, canonical order.
pub const SCRIPT_ORDER_RULE_ATTRIBUTES: &[&str] = &["run", "after", "requires", "phase"];

/// Build one schema attribute with a cty type given as its JSON encoding.
#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
#[must_use]
pub fn attribute(
    name: &str,
    cty_json: &str,
    description: &str,
    required: bool,
    optional: bool,
    computed: bool,
    sensitive: bool,
) -> pb::schema::Attribute {
    pb::schema::Attribute {
        name: name.to_owned(),
        r#type: cty_json.as_bytes().to_vec(),
        nested_type: None,
        description: description.to_owned(),
        required,
        optional,
        computed,
        sensitive,
        description_kind: pb::StringKind::Plain as i32,
        deprecated: false,
        write_only: false,
        deprecation_message: String::new(),
    }
}

/// `libredev_external_agent` schema: an agent on a machine the template does
/// not create. `auth` selects the credential mechanism; `token` is only ever
/// minted for `auth = "token"` and never leaves the state for the other
/// mechanism. `init_script` and `url` are computed, mirroring
/// [`agent_schema`].
#[must_use]
pub fn external_agent_schema() -> pb::Schema {
    schema(
        vec![
            attribute(
                "url",
                CTY_STRING,
                "Control-plane URL the agent dials home to. Defaults to the provider's `url` or `LIBREDEV_URL`.",
                false,
                true,
                true,
                false,
            ),
            attribute(
                "os",
                CTY_STRING,
                "Operating system the machine runs: linux, windows, macos, freebsd, or openbsd.",
                true,
                false,
                false,
                false,
            ),
            attribute(
                "arch",
                CTY_STRING,
                "CPU architecture the machine runs: amd64, armv7, or arm64.",
                true,
                false,
                false,
                false,
            ),
            attribute(
                "auth",
                CTY_STRING,
                "Credential mechanism: \"token\" (default) mints a bearer agent token; \"instance-id\" declares platform-instance-identity authentication and mints no token. Provider-specific auth aliases are normalized to this marker plus identity_provider.",
                false,
                true,
                true,
                false,
            ),
            attribute(
                "identity_provider",
                CTY_STRING,
                "Cloud instance-identity provider: aws-instance-identity, azure-instance-identity, or google-instance-identity. Required for instance-id authentication.",
                false,
                true,
                false,
                false,
            ),
            attribute(
                "instance_id",
                CTY_STRING,
                "Optional platform instance identifier of the machine (informational).",
                false,
                true,
                false,
                false,
            ),
            attribute(
                "id",
                CTY_STRING,
                "External agent identifier (UUIDv7, minted at apply).",
                false,
                false,
                true,
                false,
            ),
            attribute(
                "token",
                CTY_STRING,
                "Bearer token the install command carries (ldv_ag_..., minted at apply for \"token\" auth; empty for \"instance-id\").",
                false,
                false,
                true,
                true,
            ),
            attribute(
                "init_script",
                CTY_STRING,
                "Bootstrap command that installs and starts the agent on the machine.",
                false,
                false,
                true,
                false,
            ),
        ],
        Vec::new(),
        "An agent that runs on a physical machine or VM the template does not manage. The \
         install command the operator copies from the dashboard is the whole lifecycle: the \
         machine exists before the workspace and outlives it.",
    )
}

/// The offline `libredev_script` declaration schema. Execution remains in the
/// provisioner/agent lifecycle; this resource only carries the declaration.
#[must_use]
#[allow(clippy::too_many_lines)] // paired static schema attributes
pub fn script_schema() -> pb::Schema {
    schema(
        vec![
            required("agent_id", CTY_STRING, "Parent agent id or token."),
            required(
                "display_name",
                CTY_STRING,
                "Display name used in script logs.",
            ),
            optional("icon", CTY_STRING, "Script icon URL.", false),
            required("script", CTY_STRING, "Shell command to execute."),
            optional(
                "run_on_start",
                CTY_BOOL,
                "Run when the agent starts.",
                false,
            ),
            optional("run_on_stop", CTY_BOOL, "Run when the agent stops.", false),
            optional(
                "start_blocks_login",
                CTY_BOOL,
                "Delay workspace login until this start script finishes.",
                false,
            ),
            optional("log_path", CTY_STRING, "Script log file path.", false),
            optional(
                "run_as",
                CTY_STRING,
                "Operating-system user used to run the script.",
                false,
            ),
            optional(
                "timeout",
                CTY_NUMBER,
                "Execution timeout in whole seconds; zero means no timeout.",
                false,
            ),
            optional(
                "cron",
                CTY_STRING,
                "Six-field cron schedule; empty disables scheduling.",
                false,
            ),
            computed("id", CTY_STRING, "Resource id (UUIDv7, minted at apply)."),
        ],
        Vec::new(),
        "A workspace lifecycle script declaration; ordering is declared separately by libredev_script_order.",
    )
}

/// The offline `libredev_env` declaration schema. Duplicate merge behavior is
/// enforced by the existing control-plane projection, including `error`.
#[must_use]
pub fn env_schema() -> pb::Schema {
    schema(
        vec![
            required("agent_id", CTY_STRING, "Parent agent id or token."),
            required("name", CTY_STRING, "Environment variable name."),
            optional("value", CTY_STRING, "Environment variable value.", false),
            optional(
                "merge_strategy",
                CTY_STRING,
                "Duplicate handling: replace, append, prepend, or error (default replace).",
                false,
            ),
            computed("id", CTY_STRING, "Resource id (UUIDv7, minted at apply)."),
        ],
        Vec::new(),
        "One environment variable attached to a workspace agent.",
    )
}

/// Assemble a schema block into a version-0 resource/provider schema.
#[must_use]
pub fn schema(
    attributes: Vec<pb::schema::Attribute>,
    block_types: Vec<pb::schema::NestedBlock>,
    description: &str,
) -> pb::Schema {
    pb::Schema {
        version: 0,
        block: Some(pb::schema::Block {
            version: 0,
            attributes,
            block_types,
            description: description.to_owned(),
            description_kind: pb::StringKind::Plain as i32,
            deprecated: false,
            deprecation_message: String::new(),
        }),
    }
}

/// The `provider "libredev" { url = ... }` schema: `url` defaults to the
/// `LIBREDEV_AGENT_URL` environment variable the bridge injects.
#[must_use]
pub fn provider_schema() -> pb::Schema {
    schema(
        vec![attribute(
            "url",
            CTY_STRING,
            "libredev server access URL. Defaults to the LIBREDEV_AGENT_URL environment variable.",
            false,
            true,
            false,
            false,
        )],
        Vec::new(),
        "Configuration for the bundled libredev provider.",
    )
}

fn metadata_block() -> pb::schema::NestedBlock {
    pb::schema::NestedBlock {
        type_name: "metadata".to_owned(),
        block: Some(pb::schema::Block {
            version: 0,
            attributes: vec![
                attribute(
                    "key",
                    CTY_STRING,
                    "Metadata key.",
                    true,
                    false,
                    false,
                    false,
                ),
                attribute(
                    "display_name",
                    CTY_STRING,
                    "Human-readable label.",
                    false,
                    true,
                    false,
                    false,
                ),
                attribute(
                    "script",
                    CTY_STRING,
                    "Command executed to collect the value.",
                    true,
                    false,
                    false,
                    false,
                ),
                attribute(
                    "timeout",
                    CTY_NUMBER,
                    "Collection timeout in seconds.",
                    true,
                    false,
                    false,
                    false,
                ),
                attribute(
                    "interval",
                    CTY_NUMBER,
                    "Collection interval in seconds; 0 collects once.",
                    false,
                    true,
                    false,
                    false,
                ),
                attribute(
                    "order",
                    CTY_NUMBER,
                    "Display order.",
                    false,
                    true,
                    false,
                    false,
                ),
            ],
            block_types: Vec::new(),
            description: "Agent metadata collector.".to_owned(),
            description_kind: pb::StringKind::Plain as i32,
            deprecated: false,
            deprecation_message: String::new(),
        }),
        nesting: pb::schema::nested_block::NestingMode::List as i32,
        min_items: 0,
        max_items: 0,
    }
}

/// The `libredev_agent` resource schema (spec 20 sections 3.2/5.5).
#[must_use]
#[allow(clippy::too_many_lines)] // static schema table; splitting scatters paired attribute definitions
pub fn agent_schema() -> pb::Schema {
    schema(
        vec![
            attribute(
                "url",
                CTY_STRING,
                "Control plane URL the agent dials; defaults to LIBREDEV_AGENT_URL.",
                false,
                true,
                true,
                false,
            ),
            attribute(
                "instance_id",
                CTY_STRING,
                "Compute instance identifier this agent belongs to.",
                false,
                true,
                true,
                false,
            ),
            attribute(
                "instance_type",
                CTY_STRING,
                "Compute instance type family.",
                false,
                true,
                true,
                false,
            ),
            attribute(
                "os",
                CTY_STRING,
                "Agent operating system: linux, windows, macos, freebsd, or openbsd.",
                true,
                false,
                false,
                false,
            ),
            attribute(
                "arch",
                CTY_STRING,
                "Agent CPU architecture: amd64, armv7, or arm64.",
                true,
                false,
                false,
                false,
            ),
            attribute(
                "env",
                CTY_MAP_STRING,
                "Environment variables exported into the agent session.",
                false,
                true,
                false,
                false,
            ),
            attribute(
                "display_apps",
                CTY_LIST_STRING,
                "Built-in display apps: vscode, vscode_insiders, web_terminal, port_forwarding_helper, or ssh_helper. Empty or omitted means none.",
                false,
                true,
                false,
                false,
            ),
            attribute(
                "startup_script",
                CTY_STRING,
                "Shell command run when the agent starts.",
                false,
                true,
                false,
                false,
            ),
            attribute(
                "startup_script_timeout",
                CTY_STRING,
                "Startup script timeout (duration string).",
                false,
                true,
                false,
                false,
            ),
            attribute(
                "shutdown_script",
                CTY_STRING,
                "Shell command run when the workspace stops.",
                false,
                true,
                false,
                false,
            ),
            attribute(
                "shutdown_timeout",
                CTY_STRING,
                "Shutdown script timeout (duration string).",
                false,
                true,
                false,
                false,
            ),
            attribute(
                "id",
                CTY_STRING,
                "Agent identifier (UUIDv7, minted at apply).",
                false,
                false,
                true,
                false,
            ),
            attribute(
                "token",
                CTY_STRING,
                "Agent authentication token (ldv_ag_..., minted locally at apply).",
                false,
                false,
                true,
                true,
            ),
            attribute(
                "init_script",
                CTY_STRING,
                "Bootstrap command that starts the agent in the workspace.",
                false,
                false,
                true,
                false,
            ),
        ],
        vec![metadata_block()],
        "A workspace agent: mints its token locally and never contacts the control plane.",
    )
}

/// One fully computed attribute (data sources take no arguments).
fn computed(name: &str, cty_json: &str, description: &str) -> pb::schema::Attribute {
    attribute(name, cty_json, description, false, false, true, false)
}

/// The `libredev_agent_instance` resource (spec 20 section 5.5): joins an
/// agent to a compute instance id the bridge reads back through
/// `extract`. Both references force replacement (the reference's `ForceNew`
/// pair); the id is minted at apply.
#[must_use]
pub fn agent_instance_schema() -> pb::Schema {
    schema(
        vec![
            required(
                "agent_id",
                CTY_STRING,
                "Agent (id or token) this instance belongs to.",
            ),
            required(
                "instance_id",
                CTY_STRING,
                "Compute instance identifier reported by the platform.",
            ),
            computed("id", CTY_STRING, "Resource id (UUIDv7, minted at apply)."),
        ],
        Vec::new(),
        "Attach a compute instance id to a libredev agent.",
    )
}

/// App `share` levels accepted by `libredev_app` (reference `coder_app`; the
/// bridge defaults blank values to `owner` when extracting).
pub const APP_SHARE_LEVELS: &[&str] = &["owner", "authenticated", "public"];

/// The `libredev_app` resource (spec 20 sections 3.2/5.5): an in-workspace
/// application tile the dashboard surfaces. Fully offline; `extract` reads
/// `agent_id`, `slug`, `url`, `command`, `share`, `subdomain`, `external`,
/// `icon`, `display_name`, `order`, `group`, `tooltip`, `hidden`, `open_in`,
/// and the `healthcheck` block (interval, threshold, path, http_headers).
#[must_use]
pub fn app_schema() -> pb::Schema {
    schema(
        vec![
            required(
                "agent_id",
                CTY_STRING,
                "Agent (id or token) that hosts this app.",
            ),
            attribute(
                "display_name",
                CTY_STRING,
                "Label shown in the dashboard; defaults to the slug.",
                false,
                true,
                true,
                false,
            ),
            required(
                "slug",
                CTY_STRING,
                "URL path segment of the app; letters, digits, hyphens, and underscores.",
            ),
            optional(
                "icon",
                CTY_STRING,
                "Icon URL shown with the app tile.",
                false,
            ),
            optional(
                "url",
                CTY_STRING,
                "HTTP(S) URL the app proxies to (mutually exclusive with command).",
                false,
            ),
            attribute(
                "command",
                CTY_LIST_STRING,
                "Command to run in a workspace terminal tile (mutually exclusive with url).",
                false,
                true,
                false,
                false,
            ),
            attribute(
                "share",
                CTY_STRING,
                "Who may open the app: owner, authenticated, or public (default owner).",
                false,
                true,
                true,
                false,
            ),
            optional(
                "subdomain",
                CTY_BOOL,
                "Serve the app on its own workspace subdomain.",
                false,
            ),
            optional(
                "external",
                CTY_BOOL,
                "Open the app outside the dashboard.",
                false,
            ),
            optional("order", CTY_NUMBER, "Display order; lowest first.", false),
            optional(
                "group",
                CTY_STRING,
                "Tile group label; apps sharing a group render together.",
                false,
            ),
            optional(
                "tooltip",
                CTY_STRING,
                "Hover text shown with the app tile.",
                false,
            ),
            optional(
                "hidden",
                CTY_BOOL,
                "Keep the app registered but off the dashboard tiles.",
                false,
            ),
            optional(
                "open_in",
                CTY_STRING,
                "How the dashboard opens the app: tab, window, or slim_window (default).",
                false,
            ),
            computed("id", CTY_STRING, "Resource id (UUIDv7, minted at apply)."),
        ],
        vec![nested_block(
            "healthcheck",
            "HTTP healthcheck probe for the app (at most one).",
            vec![
                optional(
                    "interval",
                    CTY_STRING,
                    "Probe interval (duration string, for example 30s); default 1m.",
                    false,
                ),
                optional(
                    "threshold",
                    CTY_NUMBER,
                    "Consecutive failures before the app is marked unhealthy; default 1.",
                    false,
                ),
                optional(
                    "path",
                    CTY_STRING,
                    "Path probed on the app URL's origin; empty probes the app URL itself.",
                    false,
                ),
                optional(
                    "http_headers",
                    CTY_MAP_STRING,
                    "Extra headers the probe sends.",
                    false,
                ),
            ],
            1,
        )],
        "An application tile served through the agent (spec 20 section 5.5).",
    )
}

/// The `libredev_metadata` resource (spec 20 section 5.5): dashboard metadata
/// and `daily_cost` attached to another resource (or agent) by address. The
/// bridge sums `daily_cost` (spec 20 section 5.7) and attaches `item` entries
/// through `extract::decode_metadata`.
#[must_use]
pub fn metadata_schema() -> pb::Schema {
    schema(
        vec![
            required(
                "resource_id",
                CTY_STRING,
                "Address of the resource (or agent) these items describe.",
            ),
            attribute(
                "daily_cost",
                CTY_NUMBER,
                "Generic whole credits/day contributed to the workspace quota (not USD, GPU-specific, or uptime). Must be finite, non-negative, and integral; fractional and negative values are rejected during plan.",
                false,
                true,
                false,
                false,
            ),
            optional(
                "icon",
                CTY_STRING,
                "Icon URL shown with the metadata.",
                false,
            ),
            optional(
                "hide",
                CTY_BOOL,
                "Hide the described resource from the dashboard.",
                false,
            ),
            computed("id", CTY_STRING, "Resource id (UUIDv7, minted at apply)."),
        ],
        vec![nested_block(
            "item",
            "One metadata entry.",
            vec![
                required("key", CTY_STRING, "Metadata key."),
                optional(
                    "display_name",
                    CTY_STRING,
                    "Human-readable label for the entry.",
                    false,
                ),
                optional("value", CTY_STRING, "Metadata value.", false),
                optional(
                    "sensitive",
                    CTY_BOOL,
                    "Hide the value in the dashboard and API.",
                    false,
                ),
                optional("order", CTY_NUMBER, "Display order; lowest first.", false),
            ],
            0,
        )],
        "Dashboard metadata and daily cost for one resource (spec 20 section 5.5).",
    )
}

/// `libredev_devcontainer` resource (spec 38 section 2): links a parent
/// agent to one devcontainer child. Fully offline; the control plane reads
/// the link back from state at projection time, inserts the child agent row
/// under `subagent_id`, and mints the child's single-use bootstrap
/// credential at container start (spec 38 section 4). No token attribute
/// exists on this resource by design.
#[must_use]
pub fn devcontainer_schema() -> pb::Schema {
    schema(
        vec![
            required(
                "agent_id",
                CTY_STRING,
                "Parent agent (id or token) whose container hosts this devcontainer child.",
            ),
            optional(
                "name",
                CTY_STRING,
                "Optional child agent name (lowercase alphanumerics and hyphens); defaults to the sanitized `workspace_folder` basename.",
                false,
            ),
            required(
                "workspace_folder",
                CTY_STRING,
                "Absolute path of the project folder inside the parent container.",
            ),
            required(
                "config_path",
                CTY_STRING,
                "Absolute path to devcontainer.json inside the parent container; may name a folder containing it.",
            ),
            optional(
                "cpu_limit_milli",
                CTY_NUMBER,
                "CPU limit in milli-cores; deployment caps apply at container create (spec 38 section 7).",
                false,
            ),
            optional(
                "memory_limit_mb",
                CTY_NUMBER,
                "Memory limit in whole megabytes; deployment caps apply at container create (spec 38 section 7).",
                false,
            ),
            optional(
                "gpu_ids",
                CTY_LIST_STRING,
                "GPU device ids requested for the child container.",
                false,
            ),
            computed("id", CTY_STRING, "Resource id (UUIDv7, minted at apply)."),
            computed(
                "subagent_id",
                CTY_STRING,
                "Child agent UUID (minted at apply, stable across plan/apply like every provider id; the control plane projects the child agent row under this id).",
            ),
            computed(
                "subagent_name",
                CTY_STRING,
                "Effective child agent name (collision suffixes are applied server-side at projection).",
            ),
        ],
        Vec::new(),
        "A devcontainer child of a workspace agent (spec 38 section 2); carries no child credentials.",
    )
}

/// One optional argument with a provider-side default.
fn optional(
    name: &str,
    cty_json: &str,
    description: &str,
    sensitive: bool,
) -> pb::schema::Attribute {
    attribute(name, cty_json, description, false, true, false, sensitive)
}

/// One required argument.
fn required(name: &str, cty_json: &str, description: &str) -> pb::schema::Attribute {
    attribute(name, cty_json, description, true, false, false, false)
}

fn nested_block(
    type_name: &str,
    description: &str,
    attributes: Vec<pb::schema::Attribute>,
    max_items: i64,
) -> pb::schema::NestedBlock {
    pb::schema::NestedBlock {
        type_name: type_name.to_owned(),
        block: Some(pb::schema::Block {
            version: 0,
            attributes,
            block_types: Vec::new(),
            description: description.to_owned(),
            description_kind: pb::StringKind::Plain as i32,
            deprecated: false,
            deprecation_message: String::new(),
        }),
        nesting: pb::schema::nested_block::NestingMode::List as i32,
        min_items: 0,
        max_items,
    }
}

/// The `libredev_workspace` data source (spec 20 section 3.3): every
/// attribute is computed from `LIBREDEV_WORKSPACE_*` env vars the bridge
/// injects (spec 20 section 2.5 renamed per section 5.10).
#[must_use]
pub fn workspace_schema() -> pb::Schema {
    schema(
        vec![
            computed("id", CTY_STRING, "Workspace id (UUID)."),
            computed("name", CTY_STRING, "Workspace name."),
            computed(
                "transition",
                CTY_STRING,
                "Build transition: start, stop, or destroy.",
            ),
            computed(
                "start_count",
                CTY_NUMBER,
                "1 when starting, 0 when stopping; multiply resources by this to gate creation.",
            ),
            computed(
                "access_url",
                CTY_STRING,
                "Control plane access URL (no trailing slash).",
            ),
            computed("access_port", CTY_NUMBER, "Control plane access port."),
            computed("template_id", CTY_STRING, "Template id."),
            computed("template_name", CTY_STRING, "Template name."),
            computed("template_version", CTY_STRING, "Template version name."),
            computed(
                "is_prebuild",
                CTY_BOOL,
                "True while this workspace is an unclaimed prebuild.",
            ),
            computed(
                "is_prebuild_claim",
                CTY_BOOL,
                "True on the first build after a prebuild claim.",
            ),
            computed(
                "prebuild_count",
                CTY_NUMBER,
                "1 while the workspace is an unclaimed prebuild, 0 otherwise.",
            ),
        ],
        Vec::new(),
        "Metadata for the workspace being built (spec 20 section 3.3).",
    )
}

/// The `libredev_workspace_owner` data source (spec 20 section 3.3).
#[must_use]
pub fn workspace_owner_schema() -> pb::Schema {
    schema(
        vec![
            computed("id", CTY_STRING, "Owner id (UUID)."),
            computed("name", CTY_STRING, "Owner username."),
            computed("full_name", CTY_STRING, "Owner friendly name."),
            computed("email", CTY_STRING, "Owner email address."),
            computed(
                "login_type",
                CTY_STRING,
                "Owner login type (password, github, oidc, ...).",
            ),
            computed(
                "ssh_public_key",
                CTY_STRING,
                "Owner SSH public key generated for builds.",
            ),
            attribute(
                "ssh_private_key",
                CTY_STRING,
                "Owner SSH private key generated for builds.",
                false,
                false,
                true,
                true,
            ),
            attribute(
                "session_token",
                CTY_STRING,
                "Owner session token injected for this build.",
                false,
                false,
                true,
                true,
            ),
            attribute(
                "oidc_access_token",
                CTY_STRING,
                "Owner OIDC access token, when login was OIDC.",
                false,
                false,
                true,
                true,
            ),
            computed("groups", CTY_LIST_STRING, "Names of the owner's groups."),
        ],
        vec![nested_block(
            "rbac_roles",
            "One assigned RBAC role.",
            vec![
                computed("name", CTY_STRING, "Role name."),
                computed("org_id", CTY_STRING, "Organization id the role belongs to."),
            ],
            0,
        )],
        "Workspace owner metadata (spec 20 section 3.3).",
    )
}

/// The `libredev_provisioner` data source (spec 20 section 3.3): platform of
/// the host this provider process runs on, which the daemon shares.
#[must_use]
pub fn provisioner_schema() -> pb::Schema {
    schema(
        vec![
            computed("id", CTY_STRING, "Ephemeral identifier for this read."),
            computed(
                "os",
                CTY_STRING,
                "Provisioner host operating system (linux, windows, macos, freebsd, openbsd).",
            ),
            computed(
                "arch",
                CTY_STRING,
                "Provisioner host CPU architecture (amd64, armv7, arm64).",
            ),
        ],
        Vec::new(),
        "Platform of the host running the provisioner (spec 20 section 3.3).",
    )
}

/// The `libredev_parameter` data source: the full rich-parameter schema of
/// spec 04 with the resolved `value` of spec 20 sections 3.3 and 5.6.
#[must_use]
#[allow(clippy::too_many_lines)] // static schema table; splitting scatters paired attribute definitions
pub fn parameter_schema() -> pb::Schema {
    schema(
        vec![
            computed("id", CTY_STRING, "Ephemeral identifier for this read."),
            required(
                "name",
                CTY_STRING,
                "Parameter name. Changing it re-prompts users for a new value.",
            ),
            optional("display_name", CTY_STRING, "Label shown in the UI.", false),
            optional(
                "description",
                CTY_STRING,
                "Help text for the parameter form.",
                false,
            ),
            optional(
                "type",
                CTY_STRING,
                "Value type: string, number, bool, or list(string). Defaults to string.",
                false,
            ),
            optional(
                "form_type",
                CTY_STRING,
                "Form widget: radio, dropdown, input, textarea, slider, checkbox, switch, tagselect, or multiselect.",
                false,
            ),
            optional(
                "styling",
                CTY_STRING,
                "JSON object controlling UI appearance.",
                false,
            ),
            optional(
                "mutable",
                CTY_BOOL,
                "Whether the value may change between builds.",
                false,
            ),
            optional(
                "default",
                CTY_STRING,
                "Default value (string-encoded for every type).",
                false,
            ),
            optional(
                "icon",
                CTY_STRING,
                "URL of an icon shown with the parameter.",
                false,
            ),
            optional(
                "sensitive",
                CTY_BOOL,
                "Marks the value as secret (encrypted at rest by the control plane).",
                false,
            ),
            optional("order", CTY_NUMBER, "Display order; lowest first.", false),
            optional(
                "ephemeral",
                CTY_BOOL,
                "Value is not preserved between builds.",
                false,
            ),
            computed(
                "optional",
                CTY_BOOL,
                "True when a default is set (the parameter need not be supplied).",
            ),
            computed(
                "value",
                CTY_STRING,
                "Resolved value (parameter env var beats the default).",
            ),
        ],
        vec![
            nested_block(
                "option",
                "One selectable value for this parameter.",
                vec![
                    required("name", CTY_STRING, "Option label shown in the UI."),
                    optional(
                        "description",
                        CTY_STRING,
                        "What selecting this option does.",
                        false,
                    ),
                    required("value", CTY_STRING, "Value assigned when selected."),
                    optional("icon", CTY_STRING, "Option icon URL.", false),
                ],
                0,
            ),
            nested_block(
                "validation",
                "Validate user input for this parameter.",
                vec![
                    optional("min", CTY_NUMBER, "Minimum for a number parameter.", false),
                    computed("min_disabled", CTY_BOOL, "Helper: true when min is unset."),
                    optional("max", CTY_NUMBER, "Maximum for a number parameter.", false),
                    computed("max_disabled", CTY_BOOL, "Helper: true when max is unset."),
                    optional(
                        "monotonic",
                        CTY_STRING,
                        "increasing or decreasing (number only).",
                        false,
                    ),
                    optional(
                        "regex",
                        CTY_STRING,
                        "Regular expression the value must match (string only).",
                        false,
                    ),
                    optional(
                        "error",
                        CTY_STRING,
                        "Error message when validation fails.",
                        false,
                    ),
                ],
                1,
            ),
        ],
        "A rich template parameter: schema, resolved value, and validation (spec 20 section 3.3, spec 04 parameter schema).",
    )
}

/// The `libredev_workspace_preset` data source (spec 20 section 5.5): one
/// parameter bundle users can pick at workspace-create time. The read is
/// offline — the block is a declaration the bridge's import graph extraction
/// reads back out of the plan (spec 22 preset import); nothing is fetched
/// from the control plane. `last_run_at` stays an honest empty map until
/// preset runtime state ships.
#[must_use]
pub fn preset_schema() -> pb::Schema {
    schema(
        vec![
            computed("id", CTY_STRING, "Ephemeral identifier for this read."),
            required(
                "name",
                CTY_STRING,
                "Preset name; unique within the template version.",
            ),
            optional(
                "description",
                CTY_STRING,
                "Help text shown beside the preset picker.",
                false,
            ),
            optional(
                "icon",
                CTY_STRING,
                "URL of an icon shown with the preset.",
                false,
            ),
            optional(
                "default",
                CTY_BOOL,
                "Preselect this preset in create forms. At most one preset per version may set it.",
                false,
            ),
            optional(
                "parameters",
                CTY_MAP_STRING,
                "Parameter name to value pins applied when the preset is picked. Names must match `libredev_parameter` blocks in the same template.",
                false,
            ),
            computed(
                "last_run_at",
                CTY_MAP_STRING,
                "Runtime state: times the preset last ran per instance. Always empty in this build.",
            ),
        ],
        vec![nested_block(
            "prebuild",
            "Keep warm workspace instances ready for this preset.",
            vec![
                optional(
                    "instances",
                    CTY_NUMBER,
                    "Desired number of ready instances. 0 (the default) disables the pool.",
                    false,
                ),
                optional(
                    "expiration_policy",
                    CTY_STRING,
                    "How long a ready instance survives unpicked (duration, for example 30m or 24h; empty or never means it does not expire).",
                    false,
                ),
                optional(
                    "scheduling",
                    CTY_STRING,
                    "Cron expression restricting when the pool refills.",
                    false,
                ),
            ],
            1,
        )],
        "A named parameter bundle selectable at workspace create time (spec 20 section 5.5).",
    )
}

/// The `libredev_workspace_tags` data source. Tags are a declaration echoed
/// into state; static and parameter-backed values are also analyzed by the
/// bridge before the plan.
#[must_use]
pub fn workspace_tags_schema() -> pb::Schema {
    schema(
        vec![
            computed("id", CTY_STRING, "Ephemeral identifier for this read."),
            optional(
                "tags",
                CTY_MAP_STRING,
                "Workspace tags used for scheduling and prebuild matching.",
                false,
            ),
        ],
        Vec::new(),
        "Workspace tags for scheduling and prebuild matching.",
    )
}

/// The `libredev_script_order` data source. Rules are echoed without reordering
/// so the extractor can resolve selectors and preserve dependency semantics.
#[must_use]
pub fn script_order_schema() -> pb::Schema {
    let mut rule = nested_block(
        "rule",
        "One ordering rule between scripts on the same agent.",
        vec![
            required(
                "run",
                CTY_LIST_STRING,
                "Script selectors that wait for the prerequisites.",
            ),
            required(
                "after",
                CTY_LIST_STRING,
                "Script selectors that must finish first.",
            ),
            optional(
                "requires",
                CTY_STRING,
                "Required prerequisite outcome: success (default) or completion.",
                false,
            ),
            optional(
                "phase",
                CTY_STRING,
                "Optional lifecycle filter: start or stop.",
                false,
            ),
        ],
        0,
    );
    rule.min_items = 1;
    schema(
        vec![computed(
            "id",
            CTY_STRING,
            "Ephemeral identifier for this read.",
        )],
        vec![rule],
        "Deterministic libredev_script execution ordering.",
    )
}

#[cfg(test)]
mod tests {
    use super::{
        AGENT_ATTRIBUTES, AGENT_INSTANCE_ATTRIBUTES, APP_ATTRIBUTES, CTY_LIST_STRING, CTY_STRING,
        DEVCONTAINER_ATTRIBUTES, ENV_ATTRIBUTES, METADATA_ITEM_ATTRIBUTES, PARAMETER_ATTRIBUTES,
        PROVISIONER_ATTRIBUTES, SCRIPT_ATTRIBUTES, SCRIPT_ORDER_ATTRIBUTES,
        SCRIPT_ORDER_RULE_ATTRIBUTES, WORKSPACE_ATTRIBUTES, WORKSPACE_OWNER_ATTRIBUTES,
        WORKSPACE_TAGS_ATTRIBUTES, agent_instance_schema, agent_schema, app_schema,
        devcontainer_schema, env_schema, metadata_schema, parameter_schema, provider_schema,
        provisioner_schema, script_order_schema, script_schema, workspace_owner_schema,
        workspace_schema, workspace_tags_schema,
    };
    use crate::proto as pb;

    #[test]
    fn agent_schema_declares_every_state_attribute() {
        let block = agent_schema().block.expect("agent block");
        let names: Vec<&str> = block.attributes.iter().map(|a| a.name.as_str()).collect();
        // The state list carries `metadata` too (nested blocks are object
        // keys in cty), but in the proto schema it is a block type, so the
        // attribute comparison is over the rest.
        let expected: Vec<&str> = AGENT_ATTRIBUTES
            .iter()
            .copied()
            .filter(|name| *name != "metadata")
            .collect();
        assert_eq!(names, expected);
        assert_eq!(block.block_types.len(), 1);
        assert_eq!(block.block_types[0].type_name, "metadata");
        let token = block
            .attributes
            .iter()
            .find(|a| a.name == "token")
            .expect("token attribute");
        assert!(token.sensitive && token.computed && !token.required && !token.optional);
        assert_eq!(token.r#type, CTY_STRING.as_bytes());
        let display_apps = block
            .attributes
            .iter()
            .find(|attribute| attribute.name == "display_apps")
            .expect("display_apps attribute");
        assert!(display_apps.optional && !display_apps.required && !display_apps.computed);
        assert_eq!(display_apps.r#type, CTY_LIST_STRING.as_bytes());
    }

    #[test]
    fn provider_schema_has_optional_url() {
        let block = provider_schema().block.expect("provider block");
        assert_eq!(block.attributes.len(), 1);
        assert_eq!(block.attributes[0].name, "url");
        assert!(block.attributes[0].optional);
    }

    fn names(schema: &pb::Schema) -> Vec<&str> {
        schema
            .block
            .as_ref()
            .expect("block")
            .attributes
            .iter()
            .map(|a| a.name.as_str())
            .collect()
    }

    #[test]
    fn data_source_schemas_match_their_canonical_attribute_orders() {
        assert_eq!(names(&workspace_schema()), WORKSPACE_ATTRIBUTES);
        assert_eq!(names(&workspace_owner_schema()), WORKSPACE_OWNER_ATTRIBUTES);
        assert_eq!(names(&provisioner_schema()), PROVISIONER_ATTRIBUTES);
        assert_eq!(names(&parameter_schema()), PARAMETER_ATTRIBUTES);
    }

    #[test]
    fn lifecycle_and_ordering_schemas_match_canonical_state() {
        assert_eq!(names(&script_schema()), SCRIPT_ATTRIBUTES);
        assert_eq!(names(&env_schema()), ENV_ATTRIBUTES);
        assert_eq!(names(&workspace_tags_schema()), WORKSPACE_TAGS_ATTRIBUTES);
        assert_eq!(names(&script_order_schema()), SCRIPT_ORDER_ATTRIBUTES);
        let order = script_order_schema().block.expect("script order block");
        assert_eq!(order.block_types.len(), 1);
        assert_eq!(order.block_types[0].min_items, 1);
        let rule = order.block_types[0].block.as_ref().expect("rule block");
        let rule_names: Vec<&str> = rule
            .attributes
            .iter()
            .map(|attribute| attribute.name.as_str())
            .collect();
        assert_eq!(rule_names, SCRIPT_ORDER_RULE_ATTRIBUTES);
    }

    #[test]
    fn attachment_schemas_match_their_canonical_attribute_orders() {
        assert_eq!(names(&agent_instance_schema()), AGENT_INSTANCE_ATTRIBUTES);
        // `healthcheck` is a nested block, so the attribute list excludes
        // it (the state list keeps it, like `item` on the metadata).
        let app = app_schema().block.expect("app block");
        let app_names: Vec<&str> = app.attributes.iter().map(|a| a.name.as_str()).collect();
        let expected: Vec<&str> = APP_ATTRIBUTES
            .iter()
            .copied()
            .filter(|name| *name != "healthcheck")
            .collect();
        assert_eq!(app_names, expected);
        assert_eq!(app.block_types.len(), 1);
        assert_eq!(app.block_types[0].type_name, "healthcheck");
        assert_eq!(app.block_types[0].max_items, 1);
        let check_names: Vec<&str> = app.block_types[0]
            .block
            .as_ref()
            .expect("healthcheck block")
            .attributes
            .iter()
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(check_names, super::APP_HEALTHCHECK_ATTRIBUTES);
        // `item` is a nested block, so the attribute list excludes it (the
        // state list keeps it, like `metadata` on the agent).
        let metadata = metadata_schema().block.expect("metadata block");
        let names: Vec<&str> = metadata
            .attributes
            .iter()
            .map(|a| a.name.as_str())
            .collect();
        let expected: Vec<&str> = super::METADATA_ATTRIBUTES
            .iter()
            .copied()
            .filter(|name| *name != "item")
            .collect();
        assert_eq!(names, expected);
        assert_eq!(metadata.block_types.len(), 1);
        assert_eq!(metadata.block_types[0].type_name, "item");
        let item_names: Vec<&str> = metadata.block_types[0]
            .block
            .as_ref()
            .expect("item block")
            .attributes
            .iter()
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(item_names, METADATA_ITEM_ATTRIBUTES);
    }

    #[test]
    fn devcontainer_schema_matches_the_canonical_attribute_order() {
        assert_eq!(names(&devcontainer_schema()), DEVCONTAINER_ATTRIBUTES);
        let block = devcontainer_schema().block.expect("devcontainer block");
        assert!(
            !block.attributes.iter().any(|a| a.name == "token"),
            "spec 38 section 2: the resource carries no token attribute"
        );
        for name in ["id", "subagent_id", "subagent_name"] {
            let attribute = block
                .attributes
                .iter()
                .find(|a| a.name == name)
                .expect(name);
            assert!(
                attribute.computed && !attribute.required && !attribute.optional,
                "{name} is computed-only"
            );
        }
    }

    #[test]
    fn workspace_and_provisioner_schemas_are_all_computed() {
        for schema in [workspace_schema(), provisioner_schema()] {
            for attribute in &schema.block.as_ref().expect("block").attributes {
                assert!(
                    attribute.computed && !attribute.required && !attribute.optional,
                    "{}",
                    attribute.name
                );
            }
        }
        let owner = workspace_owner_schema().block.expect("block");
        let private_key = owner
            .attributes
            .iter()
            .find(|a| a.name == "ssh_private_key")
            .expect("ssh_private_key");
        assert!(private_key.sensitive && private_key.computed);
        assert_eq!(owner.block_types.len(), 1);
        assert_eq!(owner.block_types[0].type_name, "rbac_roles");
    }

    #[test]
    fn parameter_schema_declares_arguments_and_blocks() {
        let block = parameter_schema().block.expect("block");
        let name = block
            .attributes
            .iter()
            .find(|a| a.name == "name")
            .expect("name attribute");
        assert!(name.required && !name.computed);
        let value = block
            .attributes
            .iter()
            .find(|a| a.name == "value")
            .expect("value attribute");
        assert!(value.computed && !value.required && !value.optional);
        let blocks: Vec<&str> = block
            .block_types
            .iter()
            .map(|b| b.type_name.as_str())
            .collect();
        assert_eq!(blocks, ["option", "validation"]);
        let validation = &block.block_types[1];
        assert_eq!(validation.max_items, 1);
        let validation_names: Vec<&str> = validation
            .block
            .as_ref()
            .expect("validation block")
            .attributes
            .iter()
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(validation_names, super::PARAMETER_VALIDATION_ATTRIBUTES);
        let option_names: Vec<&str> = block.block_types[0]
            .block
            .as_ref()
            .expect("option block")
            .attributes
            .iter()
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(option_names, super::PARAMETER_OPTION_ATTRIBUTES);
    }
}
