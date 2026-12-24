//! The mounted operation surface of `/api/v1` (spec 33 R2.2).
//!
//! Binding rule (spec 33 section 4.2): generated output describes mounted
//! behavior only. Every entry here must match a route actually merged into
//! `libredev-server`'s `api_router_with_auth` at HEAD, verified both ways by
//! `crates/libredev-server/tests/openapi_inventory.rs` (live 405-vs-404
//! probes plus a source scan of every `.route(...)` registration). A route
//! added to the server without a table row here fails that test; so does a
//! table row for a route the server no longer mounts.
//!
//! Request and response schemas `$ref` the shared `libredev-types` catalog
//! wherever the handler exchanges that registered DTO. Where a handler still
//! exchanges a server-local view or a free-form `serde_json::Value`, the
//! snapshot says so with an open object instead of pretending the DTO exists;
//! those routes are the DTO gaps listed in the lane handoff report.

/// Field type inside an inline object schema.
#[derive(Clone, Copy)]
pub enum Ty {
    Str,
    /// Wire JSON schema type for integer values (`i32`/`i64`/`u64`).
    Int,
    Bool,
    /// Any JSON value.
    Any,
    ArrStr,
    ArrAny,
    /// Closed wire string enum: exactly these spellings are accepted on the
    /// wire (anything else is a `VALIDATION_FAILED` 400).
    Enum(&'static [&'static str]),
    /// Opaque file part in a multipart body (`string` + `binary` format in
    /// `OpenAPI` 3.x encoding).
    Binary,
    /// Registered `libredev-types` schema nested inside an inline object.
    Ref(&'static str),
    /// Array of a registered or inline response shape nested inside an
    /// inline object (envelope rows like `{groups: [...]}`).
    Arr(&'static Res),
}

/// A property of an inline object schema.
#[derive(Clone, Copy)]
pub struct Field {
    pub name: &'static str,
    pub ty: Ty,
    pub required: bool,
}

const fn req(name: &'static str, ty: Ty) -> Field {
    Field {
        name,
        ty,
        required: true,
    }
}

const fn opt(name: &'static str, ty: Ty) -> Field {
    Field {
        name,
        ty,
        required: false,
    }
}

/// A query parameter (all list filters arrive as strings; the server
/// validates and reports `VALIDATION_FAILED`).
#[derive(Clone, Copy)]
pub struct QueryParam {
    pub name: &'static str,
    pub required: bool,
}

const fn q(name: &'static str) -> QueryParam {
    QueryParam {
        name,
        required: false,
    }
}

const fn q_req(name: &'static str) -> QueryParam {
    QueryParam {
        name,
        required: true,
    }
}

/// Request body schema. `None` means the route takes no body.
#[derive(Clone, Copy)]
pub enum Req {
    None,
    /// Registered `libredev-types` schema.
    Ref(&'static str),
    /// Handler accepts any JSON object.
    Freeform,
    /// `multipart/form-data` with the listed parts (upload routes that
    /// reject anything but a multipart body).
    Multipart(&'static [Field]),
    Obj(&'static [Field]),
    /// `application/json` object whose mounted parser is
    /// `deny_unknown_fields`: renders `additionalProperties: false` so the
    /// contract refuses exactly what the handler refuses.
    ObjStrict(&'static [Field]),
}

/// Response schema for a `2xx` body.
#[derive(Clone, Copy)]
pub enum Res {
    /// Registered schema name.
    Ref(&'static str),
    /// Any JSON object (server-local view without a registered DTO).
    Freeform,
    Obj(&'static [Field]),
    Arr(&'static Res),
    /// Server `Page<T>` shape `{ items, next_cursor }` (spec 16 section 2.1).
    Page(&'static Res),
    /// Server-Sent Events `data` payload; renders as `text/event-stream`.
    Sse(&'static Res),
}

/// Success outcome shape; `code` is the exact status when pinned and `"2XX"`
/// where the handler's success code varies (upsert-style routes).
#[derive(Clone, Copy)]
pub struct Success {
    /// Exact status code, or `"2XX"` for "any 2xx the handler may return".
    pub code: &'static str,
    /// Second success code the same handler answers with the identical body
    /// (e.g. content-addressed uploads: 201 first insert, 200 dedup).
    pub alt: Option<&'static str>,
    pub body: Option<Res>,
}

impl Success {
    const fn json(code: &'static str, body: Res) -> Self {
        Self {
            code,
            alt: None,
            body: Some(body),
        }
    }
    /// `code` plus a second, body-identical success status `alt`.
    const fn json_alt(code: &'static str, alt: &'static str, body: Res) -> Self {
        Self {
            code,
            alt: Some(alt),
            body: Some(body),
        }
    }
    const fn no_content() -> Self {
        Self {
            code: "204",
            alt: None,
            body: None,
        }
    }
    /// Server-Sent Events stream; `item` describes each event's `data` JSON.
    const fn sse(item: Res) -> Self {
        Self {
            code: "200",
            alt: None,
            body: Some(item),
        }
    }
    /// Server-Sent Events stream rendered with a `text/event-stream` content
    /// type (spec 21 section 2.2 realtime streams).
    const fn event_stream(item: &'static Res) -> Self {
        Self {
            code: "200",
            alt: None,
            body: Some(Res::Sse(item)),
        }
    }
    /// WebSocket upgrade: 101 with no documented message schema.
    const fn websocket() -> Self {
        Self {
            code: "101",
            alt: None,
            body: None,
        }
    }
    /// 302 browser handoff; no JSON body.
    const fn redirect() -> Self {
        Self {
            code: "302",
            alt: None,
            body: None,
        }
    }
    const fn binary() -> Self {
        Self {
            code: "200",
            alt: None,
            body: None,
        }
    }
    const fn text() -> Self {
        Self {
            code: "200",
            alt: None,
            body: None,
        }
    }
    const fn any(code: &'static str, body: Res) -> Self {
        Self {
            code,
            alt: None,
            body: Some(body),
        }
    }
}

/// One mounted method+path operation.
#[derive(Clone, Copy)]
pub struct Op {
    pub method: &'static str,
    /// Path relative to the `/api/v1` server (spec 16 section 4.1); the
    /// literal `{param}` names match the axum route strings exactly.
    pub path: &'static str,
    pub summary: &'static str,
    /// `true` when no session or bearer token is required.
    pub public: bool,
    pub req: Req,
    pub ok: Success,
    pub query: &'static [QueryParam],
}

// ---------------------------------------------------------------------------
// Shared inline schemas
// ---------------------------------------------------------------------------

pub static FREEFORM: Res = Res::Freeform;
/// The mounted backfill/user mutation handlers all return the same full
/// `types::User` projection, including explicit nulls and service-account
/// fields. Keep this as a registered reference rather than a free-form object.
pub static USER: Res = Res::Ref("User");
pub static PAGE_FREEFORM: Res = Res::Page(&FREEFORM);
pub static ARR_FREEFORM: Res = Res::Arr(&FREEFORM);
pub static OBJ_FREEFORM: Res = Res::Obj(&[]);

/// Public metadata returned by the owner/RBAC Git SSH key routes.
static GIT_SSH_KEY: Res = Res::Obj(&[
    req("user_id", Ty::Str),
    req("public_key", Ty::Str),
    req("created_at", Ty::Str),
    req("updated_at", Ty::Str),
]);

/// Agent-only key delivery. The private half is never part of the user DTO.
static AGENT_GIT_SSH_KEY: Res =
    Res::Obj(&[req("public_key", Ty::Str), req("private_key", Ty::Str)]);

/// Install credential for one external (physical-machine / VM) agent.
/// Identity payloads are secret-free (command + provider selector); only
/// the legacy token path carries the agent bearer secret, and it is
/// absent there.
static EXTERNAL_AGENT_CREDENTIALS: Res = Res::Obj(&[
    req("command", Ty::Str),
    opt("agent_token", Ty::Str),
    opt("identity_provider", Ty::Str),
]);

/// One organization role plus the caller-specific assignment metadata
/// (`users/custom_roles` surface: catalog, single read, create/update).
static ORGANIZATION_ROLE: Res = Res::Obj(&[
    req("id", Ty::Str),
    req("name", Ty::Str),
    req("display_name", Ty::Str),
    // Always serialized; null for site-scope (built-in) roles.
    req("organization_id", Ty::Any),
    req("is_system", Ty::Bool),
    req("grants", Ty::ArrAny),
    req("assignable", Ty::Bool),
    req("built_in", Ty::Bool),
]);

/// Resolved quiet-hours schedule for one user (raw cron plus next start).
static QUIET_HOURS_VIEW: Res = Res::Obj(&[
    req("raw_schedule", Ty::Str),
    req("user_set", Ty::Bool),
    req("user_can_set", Ty::Bool),
    req("time", Ty::Str),
    req("timezone", Ty::Str),
    // Always serialized; null while no schedule is configured.
    req("next", Ty::Any),
]);

/// Deployment-wide quiet-hours settings (owner-only surface).
static DEPLOYMENT_QUIET_HOURS_VIEW: Res =
    Res::Obj(&[req("raw_schedule", Ty::Str), req("allow_custom", Ty::Bool)]);

/// User default workspace schedule (autostart cron plus autostop TTL). The
/// empty string means "no default"; `ttl_ms: 0` means "no autostop".
static USER_DEFAULT_SCHEDULE: Res = Res::Obj(&[
    req("autostart_schedule", Ty::Str),
    opt("ttl_ms", Ty::Int),
    opt("apply_to_existing_workspaces", Ty::Bool),
    opt("excluded_workspace_ids", Ty::ArrStr),
]);

/// One workspace proxy row (`workspace_proxy` surface; browser-safe view —
/// the credential never appears). Registration facts are null until the
/// proxy first registers; status is the wire enum
/// `offline|connected|unhealthy|deregistered`.
static WORKSPACE_PROXY_VIEW: Res = Res::Obj(&[
    req("id", Ty::Str),
    req("name", Ty::Str),
    req("display_name", Ty::Str),
    req("icon", Ty::Str),
    req("region_id", Ty::Int),
    req("wildcard_hostname", Ty::Str),
    req("endpoint_host", Ty::Str),
    req("wss_path", Ty::Str),
    req("stun_port", Ty::Int),
    req("heartbeat_ttl_seconds", Ty::Int),
    req("version", Ty::Str),
    req("status", Ty::Str),
    // Always serialized; null before the first registration/heartbeat and
    // while not gracefully deregistered.
    req("registered_at", Ty::Any),
    req("last_heartbeat_at", Ty::Any),
    req("deregistered_at", Ty::Any),
    req("created_at", Ty::Str),
]);

/// ACL view shared by the workspace and template `permissions` surfaces
/// (`acl::PermissionsView`): grants resolve to `acl::PermissionGrant` rows
/// (`principal_type|principal_id|principal_name|principal_display_name|
/// actions`).
static PERMISSIONS_VIEW: Res = Res::Obj(&[
    req("grants", Ty::ArrAny),
    req("can_manage", Ty::Bool),
    req("available_actions", Ty::ArrStr),
]);

/// ACL mutation body shared by both `permissions` surfaces: PUT replaces
/// the principal's action set (non-empty), DELETE removes listed actions or
/// the whole principal when `actions` is absent.
static PERMISSION_MUTATION: Req = Req::Obj(&[
    req("principal_type", Ty::Str),
    req("principal_id", Ty::Str),
    opt("actions", Ty::ArrStr),
]);

/// Build timing lanes for the build timeline (`builds::timings`):
/// provisioner RPC spans, agent script spans, and agent connection spans,
/// each newest-last.
static BUILD_TIMINGS: Res = Res::Obj(&[
    req("provisioner_timings", Ty::ArrAny),
    req("agent_script_timings", Ty::ArrAny),
    req("agent_connection_timings", Ty::ArrAny),
]);

/// Live agent-firewall policy for one organization (`firewall::PolicyView`);
/// `version: 0` with no rules means "never published". `rules` entries are
/// `FirewallRule` rows.
static POLICY_VIEW: Res = Res::Obj(&[
    req("organization_id", Ty::Str),
    req("enabled", Ty::Bool),
    req("default_action", Ty::Str),
    req("version", Ty::Int),
    req("rules", Ty::ArrAny),
    // Always serialized; null until the first explicit update.
    req("updated_at", Ty::Any),
]);

/// One row of the firewall policy version history.
static FIREWALL_VERSION_ROW: Res = Res::Obj(&[
    req("version", Ty::Int),
    req("enabled", Ty::Bool),
    req("default_action", Ty::Str),
    req("created_by", Ty::Str),
    req("created_at", Ty::Str),
]);

/// One persisted agent network session as it reads back to the API.
static NETWORK_SESSION: Res = Res::Obj(&[
    req("id", Ty::Str),
    req("agent_id", Ty::Str),
    req("workspace_id", Ty::Str),
    req("organization_id", Ty::Str),
    req("owner_id", Ty::Str),
    req("confined_process_name", Ty::Str),
    req("last_sequence_number", Ty::Int),
    req("started_at", Ty::Str),
    // Always serialized; null until the first update.
    req("updated_at", Ty::Any),
]);

/// Cursor page of the firewall decision trail; `next_sequence_number`
/// replays directly as the next request's `after`. `decisions` entries are
/// decision rows with their arrival attributes.
static DECISION_PAGE: Res = Res::Obj(&[
    req("decisions", Ty::ArrAny),
    req("next_sequence_number", Ty::Int),
]);

/// The agent-pulled firewall policy (`FirewallRulesResponse`); an
/// organization that never published answers `version: 0`, disabled, empty.
static AGENT_FIREWALL_RULES: Res = Res::Obj(&[
    req("enabled", Ty::Bool),
    req("default_action", Ty::Str),
    req("version", Ty::Int),
    req("rules", Ty::ArrAny),
]);

/// Successful instance-identity exchange: a fresh `ldv_ag_...` agent
/// session token bound to the verified cloud instance.
static EXCHANGE_SESSION_TOKEN: Res = Res::Obj(&[req("session_token", Ty::Str)]);

/// Item schema for the workspace event SSE (spec 21 section 2.2).
static SSE_WORKSPACE_EVENT: Res = Res::Ref("WorkspaceEvent");
static SSE_DEVCONTAINER: Res = Res::Ref("Devcontainer");

/// One complete listening-port snapshot delivered per SSE event on the
/// ports watch stream (`ports_stream.rs`; latest-only store replays the
/// current snapshot on every connect).
static SSE_LISTENING_PORTS: Res = Res::Obj(&[
    req("agent_id", Ty::Str),
    req("protocol", Ty::Str),
    req("ports", Ty::ArrAny),
    req("collected_at", Ty::Any),
    req("stale", Ty::Bool),
]);

/// Wire shape of an agent metadata watch frame: the full current set of
/// reported entries (mirrors `libredev_types::agents::AgentMetadataEntry`;
/// sensitive values arrive masked).
static AGENT_METADATA_ENTRY: Res = Res::Obj(&[
    opt("collected_at", Ty::Any),
    req("age_seconds", Ty::Int),
    req("key", Ty::Str),
    req("display_name", Ty::Str),
    req("value", Ty::Str),
    req("error", Ty::Str),
]);
static SSE_AGENT_METADATA: Res = Res::Arr(&AGENT_METADATA_ENTRY);

/// Wire shape of an inbox notification event for the notification SSE,
/// mirroring the realtime notification stream payload (spec 21 section 2.2;
/// `inbox_notifications` columns minus `icon`/`actions`/`targets`).
static SSE_INBOX_NOTIFICATION: Res = Res::Obj(&[
    opt("archived_at", Ty::Str),
    req("content", Ty::Str),
    req("created_at", Ty::Str),
    req("id", Ty::Str),
    opt("read_at", Ty::Str),
    req("template_name", Ty::Str),
    req("title", Ty::Str),
]);

// ---------------------------------------------------------------------------
// The table, grouped by the server module that mounts it.
// ---------------------------------------------------------------------------

pub static OPS: &[Op] = &[
    // -- router.rs: system identity ------------------------------------------
    Op {
        method: "get",
        path: "/buildinfo",
        summary: "Local build identity, zero outbound calls",
        public: true,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/health",
        summary: "Sectioned deployment health report; cached for health.check_refresh (spec 17 section 2.2)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("HealthReport")),
        query: &[q("force")],
    },
    Op {
        method: "get",
        path: "/debug/health/settings",
        summary: "Read the dismissed (muted) health sections (deployment read)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("HealthSettings")),
        query: &[],
    },
    Op {
        method: "put",
        path: "/debug/health/settings",
        summary: "Replace the dismissed (muted) health sections (deployment update)",
        public: false,
        req: Req::Ref("HealthSettings"),
        ok: Success::json("200", Res::Ref("HealthSettings")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/replicas",
        summary: "Replica registry health (spec 21 section 2.6)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("ReplicasResponse")),
        query: &[],
    },
    // -- router.rs -> middleware/security_headers.rs: CSP report-uri target --
    Op {
        method: "post",
        path: "/csp-report",
        summary: "Log a browser CSP violation report (unauthenticated, size-capped)",
        public: true,
        req: Req::Obj(&[opt("csp-report", Ty::Any)]),
        ok: Success::no_content(),
        query: &[],
    },
    // -- authn/handlers.rs: auth_router --------------------------------------
    Op {
        method: "post",
        path: "/auth/session",
        summary: "Password login; sets the session cookie",
        public: true,
        req: Req::Ref("LoginRequest"),
        ok: Success::json("200", Res::Ref("LoginResponse")),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/auth/session",
        summary: "Revoke the current session",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "get",
        path: "/auth/methods",
        summary: "Enabled login methods",
        public: true,
        req: Req::None,
        ok: Success::json("200", Res::Ref("AuthMethods")),
        query: &[],
    },
    Op {
        method: "post",
        path: "/bootstrap",
        summary: "Create the initial administrator (one-time setup token, C11)",
        public: true,
        req: Req::Ref("BootstrapRequest"),
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/users/me/tokens",
        summary: "List the caller's API tokens",
        public: false,
        req: Req::None,
        ok: Success::json("200", ARR_FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/users/me/tokens",
        summary: "Create an API token; the secret is returned once",
        public: false,
        req: Req::Ref("CreateTokenRequest"),
        ok: Success::json("201", Res::Ref("CreateTokenResponse")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/tokens/{id}",
        summary: "Read one API token record",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/tokens/{id}",
        summary: "Delete an API token",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "post",
        path: "/tokens/{id}/expire",
        summary: "Expire an API token immediately",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "get",
        path: "/users/{user}/tokens",
        summary: "List one user's API tokens (token:manage scope; include_all stamps owners)",
        public: false,
        req: Req::None,
        ok: Success::json("200", ARR_FREEFORM),
        query: &[
            q("include_all"),
            q("include_expired"),
            q("include_revoked"),
            q("kind"),
        ],
    },
    Op {
        method: "post",
        path: "/users/{user}/tokens",
        summary: "Create an API token for a user (self-service or admin fleet mint; secret returned once)",
        public: false,
        req: Req::Ref("CreateTokenRequest"),
        ok: Success::json("201", Res::Ref("CreateTokenResponse")),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/users/{user}/tokens/{token}",
        summary: "Revoke one of a user's API tokens (admin fleet surface, audited)",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/users/{user}/tokens",
        summary: "Revoke every active PAT of a user (offboarding sweep, audited)",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "get",
        path: "/tokens/config",
        summary: "Token lifetime policy enforced by the create forms (no secrets)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("TokenConfig")),
        query: &[],
    },
    Op {
        method: "put",
        path: "/users/me/password",
        summary: "Change the caller's password; rotates the session",
        public: false,
        req: Req::Obj(&[req("old_password", Ty::Str), req("new_password", Ty::Str)]),
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "post",
        path: "/auth/otp/request",
        summary: "Request a one-time password recovery code",
        public: true,
        req: Req::Obj(&[req("email", Ty::Str)]),
        ok: Success {
            code: "2XX",
            alt: None,
            body: None,
        },
        query: &[],
    },
    Op {
        method: "post",
        path: "/auth/otp/change-password",
        summary: "Redeem an OTP code to set a new password",
        public: true,
        req: Req::Obj(&[
            req("email", Ty::Str),
            req("otp", Ty::Str),
            req("password", Ty::Str),
        ]),
        ok: Success {
            code: "2XX",
            alt: None,
            body: None,
        },
        query: &[],
    },
    Op {
        method: "post",
        path: "/auth/password/validate",
        summary: "Check a password against the policy without authenticating",
        public: true,
        req: Req::Obj(&[req("password", Ty::Str)]),
        ok: Success::json("200", Res::Obj(&[req("valid", Ty::Bool)])),
        query: &[],
    },
    // -- authn/rotation/handlers.rs: token-key rotation (spec 35 P5) ---------
    Op {
        method: "get",
        path: "/auth/tokens/keys",
        summary: "Token-key ring state (admin)",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/auth/tokens/keys/rotate",
        summary: "Add a new token-key version (admin)",
        public: false,
        req: Req::Freeform,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/auth/tokens/keys/retire",
        summary: "Retire a token-key version (admin)",
        public: false,
        req: Req::Freeform,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    // -- users/mod.rs: users tree (reads/self on backfill, writes here) ------
    Op {
        method: "post",
        path: "/users",
        summary: "Create a user (service_account=true mints a machine principal with login_type=none; organizations default to the default org)",
        public: false,
        req: Req::Obj(&[
            req("username", Ty::Str),
            opt("email", Ty::Str),
            opt("name", Ty::Str),
            opt("password", Ty::Str),
            opt("login_type", Ty::Str),
            opt("organization_ids", Ty::ArrStr),
            opt("organization_id", Ty::Str),
            opt("status", Ty::Str),
            opt("service_account", Ty::Bool),
        ]),
        ok: Success::json("201", Res::Ref("User")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/users/roles",
        summary: "List live roles with their grants",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Obj(&[req("roles", Ty::ArrAny)])),
        query: &[],
    },
    Op {
        method: "get",
        path: "/users/me/appearance",
        summary: "Read the caller's appearance settings (theme and terminal font)",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[req("theme_option", Ty::Str), req("terminal_font", Ty::Str)]),
        ),
        query: &[],
    },
    Op {
        method: "put",
        path: "/users/me/appearance",
        summary: "Update the caller's appearance settings (at least one field; closed value sets)",
        public: false,
        req: Req::Obj(&[opt("theme_option", Ty::Str), opt("terminal_font", Ty::Str)]),
        ok: Success::json(
            "200",
            Res::Obj(&[req("theme_option", Ty::Str), req("terminal_font", Ty::Str)]),
        ),
        query: &[],
    },
    Op {
        method: "patch",
        path: "/users/{user}",
        summary: "Update a user record (admin)",
        public: false,
        req: Req::Obj(&[
            opt("username", Ty::Str),
            opt("email", Ty::Str),
            opt("name", Ty::Str),
            opt("avatar_url", Ty::Str),
        ]),
        ok: Success::json("200", Res::Ref("User")),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/users/{user}",
        summary: "Delete a user",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "put",
        path: "/users/{user}/profile",
        summary: "Replace profile fields",
        public: false,
        req: Req::Obj(&[opt("name", Ty::Str), opt("avatar_url", Ty::Str)]),
        ok: Success::json("200", Res::Ref("User")),
        query: &[],
    },
    Op {
        method: "put",
        path: "/users/{user}/password",
        summary: "Set a password (self-service requires the old one)",
        public: false,
        req: Req::Obj(&[opt("old_password", Ty::Str), req("password", Ty::Str)]),
        ok: Success::json("200", Res::Ref("User")),
        query: &[],
    },
    Op {
        method: "put",
        path: "/users/{user}/roles",
        summary: "Replace the site-scope role set (admin)",
        public: false,
        req: Req::Obj(&[req("roles", Ty::ArrStr)]),
        ok: Success::json("200", Res::Ref("User")),
        query: &[],
    },
    Op {
        method: "put",
        path: "/users/{user}/status/activate",
        summary: "Activate a dormant or suspended user",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("User")),
        query: &[],
    },
    Op {
        method: "put",
        path: "/users/{user}/status/suspend",
        summary: "Suspend a user",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("User")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/users/{user}/organizations",
        summary: "List organizations a user belongs to",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    // -- secrets/http.rs: owner-only user-secret lifecycle -------------------
    Op {
        method: "get",
        path: "/users/{user}/secrets",
        summary: "List the authenticated user's value-free secret metadata",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&Res::Ref("VaultSecret"))),
        query: &[q("organization")],
    },
    Op {
        method: "post",
        path: "/users/{user}/secrets",
        summary: "Create an encrypted user secret (value is write-only)",
        public: false,
        req: Req::Ref("CreateVaultSecretRequest"),
        ok: Success::json("201", Res::Ref("VaultSecret")),
        query: &[q("organization")],
    },
    // -- secrets/batch.rs: bounded atomic dotenv/JSON/YAML import -------------
    Op {
        method: "post",
        path: "/users/{user}/secrets/batch",
        summary: "Atomically import vault secrets from `{format: env|json|yaml, content}` (bounded entries; value-free metadata returned)",
        public: false,
        req: Req::Obj(&[
            req("format", Ty::Enum(&["env", "json", "yaml"])),
            req("content", Ty::Str),
        ]),
        ok: Success::json("201", Res::Arr(&Res::Ref("VaultSecret"))),
        query: &[q("organization")],
    },
    Op {
        method: "get",
        path: "/users/{user}/secrets/{name}",
        summary: "Read one user secret's metadata without its value",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("VaultSecret")),
        query: &[q("organization")],
    },
    Op {
        method: "patch",
        path: "/users/{user}/secrets/{name}",
        summary: "Update a user secret's value, targets, description, or enabled state",
        public: false,
        req: Req::Ref("UpdateVaultSecretRequest"),
        ok: Success::json("200", Res::Ref("VaultSecret")),
        query: &[q("organization")],
    },
    Op {
        method: "delete",
        path: "/users/{user}/secrets/{name}",
        summary: "Delete a user secret",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[q("organization")],
    },
    Op {
        method: "get",
        path: "/deployment/user-secrets/capabilities",
        summary: "Read safe user-secret delivery capabilities",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[req("file_path_delivery_enabled", Ty::Bool)]),
        ),
        query: &[],
    },
    // -- git_ssh.rs: owner/RBAC public key and rotation -----------------------
    Op {
        method: "get",
        path: "/users/{user}/gitsshkey",
        summary: "Read a user's public Git SSH key without private key material",
        public: false,
        req: Req::None,
        ok: Success::json("200", GIT_SSH_KEY),
        query: &[],
    },
    Op {
        method: "put",
        path: "/users/{user}/gitsshkey",
        summary: "Regenerate a user's Git SSH keypair and return only the new public key",
        public: false,
        req: Req::None,
        ok: Success::json("200", GIT_SSH_KEY),
        query: &[],
    },
    // -- users/mod.rs: organizations tree ------------------------------------
    Op {
        method: "get",
        path: "/organizations",
        summary: "List visible organizations",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/organizations",
        summary: "Create an organization",
        public: false,
        req: Req::Obj(&[
            req("name", Ty::Str),
            opt("display_name", Ty::Str),
            opt("description", Ty::Str),
            opt("icon", Ty::Str),
        ]),
        ok: Success::json("201", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/organizations/{organization}",
        summary: "Read one organization",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "patch",
        path: "/organizations/{organization}",
        summary: "Update an organization",
        public: false,
        req: Req::Obj(&[
            opt("name", Ty::Str),
            opt("display_name", Ty::Str),
            opt("icon", Ty::Str),
            opt("description", Ty::Str),
        ]),
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/organizations/{organization}",
        summary: "Delete an organization",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/organizations/{organization}/members",
        summary: "List organization members",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[req("members", Ty::Arr(&Res::Ref("OrganizationMember")))]),
        ),
        query: &[],
    },
    Op {
        method: "post",
        path: "/organizations/{organization}/members",
        summary: "Add a member to an organization",
        public: false,
        req: Req::Ref("AddOrganizationMember"),
        ok: Success::json("201", Res::Obj(&[req("user", Ty::Ref("User"))])),
        query: &[],
    },
    Op {
        method: "get",
        path: "/organizations/{organization}/members/roles",
        summary: "List assignable organization roles",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Obj(&[req("roles", Ty::ArrAny)])),
        query: &[],
    },
    Op {
        method: "post",
        path: "/organizations/{organization}/members/roles",
        summary: "Create an organization custom role (grants must be within the caller's authority)",
        public: false,
        req: Req::Obj(&[
            req("name", Ty::Str),
            opt("display_name", Ty::Str),
            opt("grants", Ty::ArrAny),
        ]),
        ok: Success::json("201", ORGANIZATION_ROLE),
        query: &[],
    },
    Op {
        method: "put",
        path: "/organizations/{organization}/members/roles",
        summary: "Replace a custom role's display name and grants (the name selects the row; no rename)",
        public: false,
        req: Req::Obj(&[
            req("name", Ty::Str),
            opt("display_name", Ty::Str),
            opt("grants", Ty::ArrAny),
        ]),
        ok: Success::json("200", ORGANIZATION_ROLE),
        query: &[],
    },
    Op {
        method: "get",
        path: "/organizations/{organization}/members/roles/{role}",
        summary: "Read one live organization role, including system roles for inspection",
        public: false,
        req: Req::None,
        ok: Success::json("200", ORGANIZATION_ROLE),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/organizations/{organization}/members/roles/{role}",
        summary: "Soft-delete a custom role and its assignments (built-in and system roles refused)",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/organizations/{organization}/members/{user}",
        summary: "Remove a member from an organization",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[
                req("user_id", Ty::Str),
                req("organization_id", Ty::Str),
                req("deleted", Ty::Bool),
            ]),
        ),
        query: &[],
    },
    Op {
        method: "put",
        path: "/organizations/{organization}/members/{user}/roles",
        summary: "Replace a member's organization roles",
        public: false,
        req: Req::Obj(&[req("roles", Ty::ArrStr)]),
        ok: Success::json(
            "200",
            Res::Obj(&[
                req("user_id", Ty::Str),
                req("organization_id", Ty::Str),
                req("roles", Ty::ArrStr),
            ]),
        ),
        query: &[],
    },
    Op {
        method: "get",
        path: "/organizations/{organization}/groups",
        summary: "List an organization's groups",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[req("groups", Ty::Arr(&Res::Ref("Group")))]),
        ),
        query: &[],
    },
    Op {
        method: "post",
        path: "/organizations/{organization}/groups",
        summary: "Create a group with an optional generic credit/day allowance",
        public: false,
        req: Req::Obj(&[
            req("name", Ty::Str),
            opt("display_name", Ty::Str),
            opt("avatar_url", Ty::Str),
            opt("quota_allowance_credits", Ty::Int),
            opt("quota_allowance_ms", Ty::Int),
        ]),
        ok: Success::json("201", Res::Ref("Group")),
        query: &[],
    },
    // -- quotas/mod.rs: quota policies and per-user quota state --------------
    Op {
        method: "get",
        path: "/organizations/{organization}/quotas",
        summary: "List quota policies with generic credits/day and deprecated legacy fields",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&Res::Ref("QuotaPolicy"))),
        query: &[],
    },
    Op {
        method: "put",
        path: "/organizations/{organization}/quotas",
        summary: "Upsert one unit family's explicit per-user quota allowance",
        public: false,
        req: Req::Ref("UpdateQuotaPolicy"),
        ok: Success::json("200", Res::Ref("QuotaPolicy")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/users/{user}/quota",
        summary: "A user's effective generic-credit quota and latest-build consumption",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("QuotaPolicy")),
        query: &[q_req("organization_id")],
    },
    Op {
        method: "get",
        path: "/users/{user}/workspace-quota",
        summary: "Latest-build per-workspace generic-credit quota state for a user",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&Res::Ref("WorkspaceQuota"))),
        query: &[q_req("organization_id")],
    },
    // -- users/mod.rs: groups tree -------------------------------------------
    Op {
        method: "get",
        path: "/groups",
        summary: "List all visible groups",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[req("groups", Ty::Arr(&Res::Ref("Group")))]),
        ),
        query: &[],
    },
    Op {
        method: "get",
        path: "/groups/{group}",
        summary: "Read one group",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("Group")),
        query: &[],
    },
    Op {
        method: "patch",
        path: "/groups/{group}",
        summary: "Update a group and its independent credit/legacy allowances",
        public: false,
        req: Req::Obj(&[
            opt("name", Ty::Str),
            opt("display_name", Ty::Str),
            opt("avatar_url", Ty::Str),
            opt("quota_allowance_credits", Ty::Int),
            opt("quota_allowance_ms", Ty::Int),
        ]),
        ok: Success::json("200", Res::Ref("Group")),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/groups/{group}",
        summary: "Delete a group",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[req("id", Ty::Str), req("deleted", Ty::Bool)]),
        ),
        query: &[],
    },
    Op {
        method: "get",
        path: "/groups/{group}/members",
        summary: "List group members",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Obj(&[req("users", Ty::Arr(&Res::Ref("User")))])),
        query: &[],
    },
    Op {
        method: "put",
        path: "/groups/{group}/members",
        summary: "Replace the group membership",
        public: false,
        req: Req::Ref("GroupMembersRequest"),
        ok: Success::json("200", Res::Obj(&[req("users", Ty::Arr(&Res::Ref("User")))])),
        query: &[],
    },
    // -- backfill/mod.rs: users self/reads, inbox, insights ------------------
    Op {
        method: "get",
        path: "/users/me",
        summary: "The authenticated user",
        public: false,
        req: Req::None,
        ok: Success::json("200", USER),
        query: &[],
    },
    Op {
        method: "patch",
        path: "/users/me",
        summary: "Update the caller's user record",
        public: false,
        req: Req::Obj(&[
            opt("username", Ty::Str),
            opt("email", Ty::Str),
            opt("name", Ty::Str),
            opt("avatar_url", Ty::Str),
        ]),
        ok: Success::json("200", USER),
        query: &[],
    },
    Op {
        method: "get",
        path: "/users",
        summary: "Search users (cursor page)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Page(&USER)),
        query: &[
            q("q"),
            q("status"),
            q("limit"),
            q("after"),
            q("organization_id"),
        ],
    },
    Op {
        method: "get",
        path: "/users/{user}",
        summary: "Read one user",
        public: false,
        req: Req::None,
        ok: Success::json("200", USER),
        query: &[],
    },
    Op {
        method: "get",
        path: "/notifications",
        summary: "Notification inbox (cursor page)",
        public: false,
        req: Req::None,
        ok: Success::json("200", PAGE_FREEFORM),
        query: &[q("limit"), q("after"), q("unread")],
    },
    Op {
        method: "get",
        path: "/notifications/inbox",
        summary: "Notification inbox alias (cursor page)",
        public: false,
        req: Req::None,
        ok: Success::json("200", PAGE_FREEFORM),
        query: &[q("limit"), q("after"), q("unread")],
    },
    Op {
        method: "post",
        path: "/notifications/read",
        summary: "Mark inbox rows read (unknown or foreign ids are skipped)",
        public: false,
        req: Req::ObjStrict(&[req("ids", Ty::ArrStr)]),
        ok: Success::json("200", Res::Ref("MarkInboxReadResponse")),
        query: &[],
    },
    Op {
        method: "put",
        path: "/notifications/inbox/read-all",
        summary: "Mark every unread inbox row the caller owns read; idempotent replay updates zero rows (personal update scope)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("MarkInboxReadResponse")),
        query: &[],
    },
    Op {
        method: "put",
        path: "/notifications/inbox/{id}/read",
        summary: "Set one inbox row's read state (both directions); foreign, archived, deleted, and unknown ids answer 404 identically (personal update scope)",
        public: false,
        req: Req::Ref("MarkInboxRead"),
        ok: Success::json("200", Res::Ref("SetInboxReadResponse")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/insights/usage",
        summary: "Usage rollup summary for the period",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[
                req("period_start", Ty::Str),
                req("period_end", Ty::Str),
                req("active_user_count", Ty::Int),
                req("workspace_count", Ty::Int),
            ]),
        ),
        query: &[q("offset"), q("width_days"), q("organization_id")],
    },
    Op {
        method: "get",
        path: "/insights/daus",
        summary: "Daily active users per local day over the window (deployment read grant)",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[req("entries", Ty::ArrAny), req("tz_hour_offset", Ty::Int)]),
        ),
        query: &[
            q("start_time"),
            q("end_time"),
            q("tz_offset"),
            q("organization_id"),
        ],
    },
    Op {
        method: "get",
        path: "/insights/user-activity",
        summary: "Per-user workspace activity seconds over the window",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Obj(&[req("report", Ty::Any)])),
        query: &[
            q("start_time"),
            q("end_time"),
            q("template_ids"),
            q("organization_id"),
        ],
    },
    Op {
        method: "get",
        path: "/insights/user-latency",
        summary: "Per-user connection latency percentiles (p50/p95) over the window",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Obj(&[req("report", Ty::Any)])),
        query: &[
            q("start_time"),
            q("end_time"),
            q("template_ids"),
            q("organization_id"),
        ],
    },
    Op {
        method: "get",
        path: "/insights/templates",
        summary: "Template usage report and interval buckets (sections/interval select the payload)",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[opt("report", Ty::Any), opt("interval_reports", Ty::ArrAny)]),
        ),
        query: &[
            q("start_time"),
            q("end_time"),
            q("template_ids"),
            q("organization_id"),
            q("interval"),
            q("sections"),
        ],
    },
    Op {
        method: "get",
        path: "/insights/user-status-counts",
        summary: "Daily user-status counts (active/suspended/dormant) over the window",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Obj(&[req("status_counts", Ty::Any)])),
        query: &[
            q("start_time"),
            q("end_time"),
            q("timezone"),
            q("tz_offset"),
            q("organization_id"),
        ],
    },
    // -- notify/mod.rs: inbox unread count and verb alias (R2) ---------------
    Op {
        method: "get",
        path: "/notifications/unread",
        summary: "Unread inbox count for the caller",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Obj(&[req("count", Ty::Int)])),
        query: &[],
    },
    Op {
        method: "put",
        path: "/notifications/read",
        summary: "Mark inbox rows read (PUT alias)",
        public: false,
        req: Req::ObjStrict(&[req("ids", Ty::ArrStr)]),
        ok: Success::json("200", Res::Ref("MarkInboxReadResponse")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/notifications/settings",
        summary: "Read deployment notification pause settings",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Obj(&[req("notifier_paused", Ty::Bool)])),
        query: &[],
    },
    Op {
        method: "put",
        path: "/notifications/settings",
        summary: "Pause or resume deployment notification delivery",
        public: false,
        req: Req::Obj(&[opt("notifier_paused", Ty::Bool)]),
        ok: Success::json("200", Res::Obj(&[req("notifier_paused", Ty::Bool)])),
        query: &[],
    },
    Op {
        method: "get",
        path: "/notifications/templates",
        summary: "List live notification templates for preference controls",
        public: false,
        req: Req::None,
        ok: Success::json("200", ARR_FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/notifications/templates/system",
        summary: "List lifecycle notification templates",
        public: false,
        req: Req::None,
        ok: Success::json("200", ARR_FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/notifications/dispatch-methods",
        summary: "List configured notification transports and the default",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[req("available", Ty::ArrStr), req("default", Ty::Str)]),
        ),
        query: &[],
    },
    Op {
        method: "post",
        path: "/notifications/test",
        summary: "Queue an administrator test notification",
        public: false,
        req: Req::Obj(&[opt("method", Ty::Str)]),
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "post",
        path: "/notifications/custom",
        summary: "Queue a self-addressed custom notification",
        public: false,
        req: Req::Obj(&[req("content", Ty::Any)]),
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "get",
        path: "/users/me/notification-preferences",
        summary: "Read the caller's explicit notification preferences",
        public: false,
        req: Req::None,
        ok: Success::json("200", ARR_FREEFORM),
        query: &[],
    },
    Op {
        method: "put",
        path: "/users/me/notification-preferences",
        summary: "Update the caller's explicit notification preferences",
        public: false,
        req: Req::Obj(&[
            opt("template_disabled_map", Ty::Any),
            opt("disabled", Ty::Any),
        ]),
        ok: Success::json("200", ARR_FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/users/{user}/notifications/preferences",
        summary: "Read a user's notification preferences with owner or admin RBAC",
        public: false,
        req: Req::None,
        ok: Success::json("200", ARR_FREEFORM),
        query: &[],
    },
    Op {
        method: "put",
        path: "/users/{user}/notifications/preferences",
        summary: "Update a user's notification preferences with owner or admin RBAC",
        public: false,
        req: Req::Obj(&[
            opt("template_disabled_map", Ty::Any),
            opt("disabled", Ty::Any),
        ]),
        ok: Success::json("200", ARR_FREEFORM),
        query: &[],
    },
    // -- webpush/routes.rs: owner-scoped browser push subscriptions ----------
    Op {
        method: "get",
        path: "/notifications/webpush",
        summary: "Read Web Push availability and the public VAPID key (authenticated)",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[
                req("enabled", Ty::Bool),
                // Always serialized; null when Web Push is disabled.
                req("public_key", Ty::Any),
                opt("csrf_token", Ty::Str),
            ]),
        ),
        query: &[],
    },
    Op {
        method: "post",
        path: "/users/{user}/webpush/subscription",
        summary: "Create or replace a user's Web Push subscription with owner or deployment-owner RBAC",
        public: false,
        req: Req::Obj(&[
            req("endpoint", Ty::Str),
            req("auth_key", Ty::Str),
            req("p256dh_key", Ty::Str),
        ]),
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/users/{user}/webpush/subscription",
        summary: "Delete a user's Web Push subscription with owner or deployment-owner RBAC",
        public: false,
        req: Req::Obj(&[req("endpoint", Ty::Str)]),
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "post",
        path: "/users/{user}/webpush/test",
        summary: "Send a test Web Push to a user's subscriptions with owner or deployment-owner RBAC",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "get",
        path: "/notifications/stream",
        summary: "Inbox notification SSE stream (Last-Event-ID resume)",
        public: false,
        req: Req::None,
        ok: Success::event_stream(&SSE_INBOX_NOTIFICATION),
        query: &[],
    },
    Op {
        method: "get",
        path: "/notifications/stream-ws",
        summary: "Inbox notification WebSocket stream",
        public: false,
        req: Req::None,
        ok: Success::websocket(),
        query: &[],
    },
    // -- workspaces/mod.rs ----------------------------------------------------
    Op {
        method: "post",
        path: "/workspaces",
        summary: "Create a workspace (and its initial start build; 409 when the template is deprecated)",
        public: false,
        req: Req::Ref("CreateWorkspaceRequest"),
        ok: Success::json("201", FREEFORM),
        query: &[],
    },
    // -- delegated creation (mounted from workspaces/mod.rs) ---------------
    // The owner travels ONLY in the path; the body is the unchanged,
    // tolerant CreateWorkspaceRequest (forged owner/org fields are inert by
    // server validation, so the body stays open — NOT a strict parser).
    // The response is the server `WorkspaceView`, verified field-for-field
    // against the registered `Workspace` DTO (same precedent as
    // claim-prebuild).
    Op {
        method: "post",
        path: "/users/{user}/workspaces",
        summary: "Create a workspace owned by another user (delegated create; owner is the uuid-or-name path parameter only; workspace:create scope + read on the target + active target + org-pinned explicit create grant; 404 unknown/foreign target or undisclosed template, 400 inactive target, 409 name taken for that owner)",
        public: false,
        req: Req::Ref("CreateWorkspaceRequest"),
        ok: Success::json("201", Res::Ref("Workspace")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/{template_id}/available-owners",
        summary: "Users the caller may hand this template's workspaces to: active users only, org-scoped (deployment-wide for site owners), capped at 256 (read scope + template disclosure + user read inside the template org; 404 unknown or undisclosed template, 403 without org user read)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("AvailableWorkspaceOwners")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/workspaces",
        summary: "List workspaces (cursor page)",
        public: false,
        req: Req::None,
        ok: Success::json("200", PAGE_FREEFORM),
        query: &[
            q("limit"),
            q("after"),
            q("owner"),
            q("name"),
            q("favorites"),
        ],
    },
    Op {
        method: "get",
        path: "/workspaces/{workspaceId}",
        summary: "Read one workspace",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/workspaces/{workspaceId}",
        summary: "Delete a workspace (creates a delete build)",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[q("orphan")],
    },
    Op {
        method: "patch",
        path: "/workspaces/{workspaceId}",
        summary: "Update workspace identity or scheduling fields",
        public: false,
        req: Req::Ref("UpdateWorkspaceRequest"),
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/workspaces/{workspaceId}/scheduling",
        summary: "Read workspace autostart, autostop, and effective policy",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "put",
        path: "/workspaces/{workspaceId}/scheduling",
        summary: "Update workspace autostart, autostop, or automatic updates",
        public: false,
        req: Req::Ref("UpdateSchedulingRequest"),
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/workspaces/{workspaceId}/extend",
        summary: "Extend the running workspace autostop deadline",
        public: false,
        req: Req::Ref("ExtendWorkspaceRequest"),
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    // -- workspaces/scheduling.rs: quiet hours and default schedules ---------
    Op {
        method: "get",
        path: "/users/{user}/quiet-hours",
        summary: "Read a user's resolved quiet-hours schedule (owner or deployment owner)",
        public: false,
        req: Req::None,
        ok: Success::json("200", QUIET_HOURS_VIEW),
        query: &[],
    },
    Op {
        method: "put",
        path: "/users/{user}/quiet-hours",
        summary: "Set the caller's quiet-hours cron (empty clears; deployment may forbid custom)",
        public: false,
        req: Req::Obj(&[req("schedule", Ty::Str)]),
        ok: Success::json("200", QUIET_HOURS_VIEW),
        query: &[],
    },
    Op {
        method: "get",
        path: "/users/{user}/workspace-schedule",
        summary: "Read a user's default workspace schedule (autostart cron and autostop TTL)",
        public: false,
        req: Req::None,
        ok: Success::json("200", USER_DEFAULT_SCHEDULE),
        query: &[],
    },
    Op {
        method: "put",
        path: "/users/{user}/workspace-schedule",
        summary: "Set the caller's default workspace schedule, optionally applied to existing workspaces",
        public: false,
        req: Req::Obj(&[
            opt("autostart_schedule", Ty::Str),
            opt("ttl_ms", Ty::Int),
            opt("apply_to_existing_workspaces", Ty::Bool),
            opt("excluded_workspace_ids", Ty::ArrStr),
        ]),
        ok: Success::json("200", USER_DEFAULT_SCHEDULE),
        query: &[],
    },
    Op {
        method: "get",
        path: "/deployment/quiet-hours",
        summary: "Read deployment-wide quiet hours and the custom-schedule allowance (owner only)",
        public: false,
        req: Req::None,
        ok: Success::json("200", DEPLOYMENT_QUIET_HOURS_VIEW),
        query: &[],
    },
    Op {
        method: "put",
        path: "/deployment/quiet-hours",
        summary: "Set deployment-wide quiet hours and whether users may customize them (owner only)",
        public: false,
        req: Req::Obj(&[req("schedule", Ty::Str), req("allow_custom", Ty::Bool)]),
        ok: Success::json("200", DEPLOYMENT_QUIET_HOURS_VIEW),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/{templateId}/schedule",
        summary: "Read a template's autostop/autostart day-of-week policy (template read grant)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("TemplateScheduleView")),
        query: &[],
    },
    Op {
        method: "put",
        path: "/templates/{templateId}/schedule",
        summary: "Update a template's schedule policy (template manage scope and update grant)",
        public: false,
        req: Req::Ref("UpdateTemplateScheduleRequest"),
        ok: Success::json("200", Res::Ref("TemplateScheduleView")),
        query: &[],
    },
    Op {
        method: "put",
        path: "/workspaces/{workspaceId}/favorite",
        summary: "Mark a workspace as favorite",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/workspaces/{workspaceId}/favorite",
        summary: "Clear a workspace favorite",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[],
    },
    // -- workspaces/external_agent.rs (external agents) -----------------------
    Op {
        method: "get",
        path: "/workspaces/{workspaceId}/external-agent/{agentName}/credentials",
        summary: "Install command for an external agent: token-free for instance-identity auth (identity_provider set, no secret), command plus agent_token for legacy token auth",
        public: false,
        req: Req::None,
        ok: Success::json("200", EXTERNAL_AGENT_CREDENTIALS),
        query: &[],
    },
    Op {
        method: "get",
        path: "/init-script/{os}/{arch}",
        summary: "Public external-agent install script for one platform (auth arrives via env: token, token file, or token-free LIBREDEV_AGENT_AUTH identity)",
        public: true,
        req: Req::None,
        ok: Success::text(),
        query: &[],
    },
    Op {
        method: "get",
        path: "/init-script/{os}/{arch}/binary",
        summary: "Agent binary served to the install script (requires external_agent_binary_dir)",
        public: true,
        req: Req::None,
        ok: Success::binary(),
        query: &[],
    },
    // -- realtime/mod.rs (spec 21) ---------------------------------------------
    Op {
        method: "get",
        path: "/workspaces/{workspaceId}/events",
        summary: "Workspace event SSE stream (Last-Event-ID resume)",
        public: false,
        req: Req::None,
        ok: Success::event_stream(&SSE_WORKSPACE_EVENT),
        query: &[],
    },
    Op {
        method: "get",
        path: "/workspaces/{workspaceId}/events-ws",
        summary: "Workspace event WebSocket stream",
        public: false,
        req: Req::None,
        ok: Success::websocket(),
        query: &[],
    },
    // -- builds/mod.rs ---------------------------------------------------------
    Op {
        method: "post",
        path: "/workspaces/{workspaceId}/builds",
        summary: "Create a workspace build (start/stop/reset)",
        public: false,
        req: Req::Ref("CreateBuildRequest"),
        ok: Success::json("201", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/workspaces/{workspaceId}/builds",
        summary: "List a workspace's builds, newest first",
        public: false,
        req: Req::None,
        ok: Success::json("200", ARR_FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/builds/{buildId}",
        summary: "Read one build",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/builds/{buildId}/parameters",
        summary: "Read one build's durable parameters (same grant as the build read; sensitive values redacted)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&Res::Ref("BuildParameter"))),
        query: &[],
    },
    Op {
        method: "post",
        path: "/builds/{buildId}/cancel",
        summary: "Cancel a workspace build (workspace update permission required)",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[q("expect_status")],
    },
    Op {
        method: "patch",
        path: "/builds/{buildId}/cancel",
        summary: "Cancel a workspace build (PATCH alias)",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[q("expect_status")],
    },
    Op {
        method: "get",
        path: "/builds/{buildId}/resources",
        summary: "List provisioned resources of one build (embedded agents)",
        public: false,
        req: Req::None,
        ok: Success::json("200", ARR_FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/builds/{buildId}/state",
        summary: "Read one build's raw provisioner (Terraform) state; workspace_build_state read grant required, corrupted payloads reported honestly",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "put",
        path: "/builds/{buildId}/state",
        summary: "Replace/reset the latest build's provisioner state (corrupted-state escape hatch; requires confirm echo, audit reason, Terraform v4 document, workspace_build_state update grant)",
        public: false,
        req: Req::Obj(&[
            req("confirm", Ty::Str),
            req("reason", Ty::Str),
            opt("state", Ty::Str),
        ]),
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/builds/{buildId}/logs",
        summary: "Build logs (SSE follow or JSON page; numeric resume cursor)",
        public: false,
        req: Req::None,
        ok: Success::sse(Res::Ref("JobLog")),
        query: &[q("after"), q("follow")],
    },
    // -- templates/handlers.rs --------------------------------------------------
    Op {
        method: "post",
        path: "/files",
        summary: "Upload a template archive or module file (multipart form data with a `file` field; an identical byte re-upload answers 200 with the same receipt)",
        public: false,
        req: Req::Multipart(&[req("file", Ty::Binary)]),
        ok: Success::json_alt("201", "200", Res::Ref("TemplateFileUpload")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/files/{file_id}",
        summary: "Download the original uploaded file bytes after file authorization (`format` must be absent or empty; conversion is unsupported)",
        public: false,
        req: Req::None,
        ok: Success::binary(),
        query: &[q("format")],
    },
    Op {
        method: "get",
        path: "/templates",
        summary: "List visible templates",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("TemplateList")),
        query: &[q("organization")],
    },
    Op {
        method: "post",
        path: "/templates",
        summary: "Create a template",
        public: false,
        req: Req::ObjStrict(&[
            req("name", Ty::Str),
            opt("organization_name", Ty::Str),
            opt("display_name", Ty::Str),
            opt("description", Ty::Str),
            opt("icon", Ty::Str),
            opt("default_ttl_ms", Ty::Int),
            opt("provisioner", Ty::Str),
            opt(
                "max_port_share_level",
                Ty::Enum(&["owner", "organization", "authenticated", "public"]),
            ),
        ]),
        ok: Success::json("201", Res::Ref("Template")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/{template_id}",
        summary: "Read one template",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("Template")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/{template_id}/versions",
        summary: "List a template's versions",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("TemplateVersionList")),
        query: &[],
    },
    Op {
        method: "post",
        path: "/templates/{template_id}/versions",
        summary: "Create a template version (starts its import job)",
        public: false,
        req: Req::Ref("CreateTemplateVersionRequest"),
        ok: Success::json("201", Res::Ref("TemplateVersion")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/{template_id}/versions/{version_id}",
        summary: "Read one template version",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("TemplateVersion")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/{template_id}/versions/{version_id}/variables",
        summary: "Read classic template variables (template manage scope required)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&Res::Ref("TemplateVariable"))),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/{template_id}/versions/{version_id}/parameters",
        summary: "Read rich parameter schema documents for one template version",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&Res::Ref("TemplateVersionParameter"))),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/{template_id}/versions/{version_id}/source",
        summary: "Read editable template source files (template manage scope required)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("TemplateVersionSource")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/versions/{version_id}",
        summary: "Read one template version (canonical flat read)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("TemplateVersion")),
        query: &[],
    },
    // -- templates/parameters.rs (merged into templates_routes) ----------------
    Op {
        method: "post",
        path: "/templates/{template_id}/versions/{version_id}/parameters/evaluate",
        summary: "Evaluate conditional parameter defaults, visibility, and values",
        public: false,
        req: Req::Ref("EvaluateParametersRequest"),
        ok: Success::json("200", Res::Ref("EvaluateParametersResponse")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/{template_id}/versions/{version_id}/parameters/evaluate-ws",
        summary: "Bidirectional parameter evaluation WebSocket stream",
        public: false,
        req: Req::None,
        ok: Success::websocket(),
        query: &[],
    },
    // -- templates/lifecycle.rs -------------------------------------------------
    Op {
        method: "patch",
        path: "/templates/{template_id}",
        summary: "Update template metadata (rename gated on allow_renames; max_port_share_level clamps existing app/port-share rows)",
        public: false,
        req: Req::Ref("UpdateTemplateRequest"),
        ok: Success::json("200", Res::Ref("Template")),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/templates/{template_id}",
        summary: "Delete a template (409 while workspaces exist unless force; template delete permission required)",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[q("force")],
    },
    Op {
        method: "patch",
        path: "/templates/{template_id}/versions/{version_id}",
        summary: "Archive or unarchive a template version (archiving the active version conflicts)",
        public: false,
        req: Req::ObjStrict(&[req("archived", Ty::Bool)]),
        ok: Success::json("200", Res::Ref("TemplateVersion")),
        query: &[],
    },
    // -- templates/control.rs ---------------------------------------------------
    Op {
        method: "get",
        path: "/versions/{version_id}/resources",
        summary: "List resources declared by a template version import (template read permission required)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&Res::Ref("Resource"))),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/{template_id}/versions/{version_id}/resources",
        summary: "List resources declared by a nested template version import (template read permission required)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&Res::Ref("Resource"))),
        query: &[],
    },
    Op {
        method: "get",
        path: "/versions/{version_id}/logs",
        summary: "Template import logs (SSE follow or JSON page; resume cursor)",
        public: false,
        req: Req::None,
        ok: Success::sse(Res::Ref("JobLog")),
        query: &[q("after"), q("follow")],
    },
    Op {
        method: "post",
        path: "/versions/{version_id}/cancel",
        summary: "Cancel a template import (template update permission required)",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "patch",
        path: "/versions/{version_id}/cancel",
        summary: "Cancel a template import (PATCH alias)",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "post",
        path: "/versions/{version_id}/dry-run",
        summary: "Plan a template version without creating a workspace",
        public: false,
        req: Req::Ref("CreateTemplateVersionDryRunRequest"),
        ok: Success::json("201", Res::Ref("TemplateDryRunJob")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/versions/{version_id}/dry-run/{job_id}",
        summary: "Read one template dry-run job",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("TemplateDryRunJob")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/versions/{version_id}/dry-run/{job_id}/resources",
        summary: "Project resources planned by a template dry-run job",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&Res::Ref("Resource"))),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/{template_id}/versions/{version_id}/dry-run/{job_id}/resources",
        summary: "Project resources planned by a nested template dry-run job",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&Res::Ref("Resource"))),
        query: &[],
    },
    Op {
        method: "get",
        path: "/versions/{version_id}/dry-run/{job_id}/matched-provisioners",
        summary: "Count provisioners matching a template dry-run job's tags",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("MatchedProvisioners")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/{template_id}/versions/{version_id}/dry-run/{job_id}/matched-provisioners",
        summary: "Count provisioners matching a nested template dry-run job's tags",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("MatchedProvisioners")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/versions/{version_id}/dry-run/{job_id}/logs",
        summary: "Template dry-run logs (SSE follow or JSON page)",
        public: false,
        req: Req::None,
        ok: Success::sse(Res::Ref("JobLog")),
        query: &[q("after"), q("follow")],
    },
    Op {
        method: "post",
        path: "/versions/{version_id}/dry-run/{job_id}/cancel",
        summary: "Cancel a template dry run (template and workspace update required)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("TemplateDryRunJob")),
        query: &[],
    },
    Op {
        method: "patch",
        path: "/versions/{version_id}/dry-run/{job_id}/cancel",
        summary: "Cancel a template dry run (PATCH alias)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("TemplateDryRunJob")),
        query: &[],
    },
    Op {
        method: "put",
        path: "/templates/{template_id}/versions/active",
        summary: "Activate a template version",
        public: false,
        req: Req::ObjStrict(&[req("version_id", Ty::Str)]),
        ok: Success::json("200", Res::Ref("Template")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/examples",
        summary: "List the bundled example templates",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("TemplateExampleList")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/examples/{example_id}",
        summary: "Read one example template",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("TemplateExample")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/examples/{example_id}/archive",
        summary: "Download an example template archive (tar)",
        public: false,
        req: Req::None,
        ok: Success::binary(),
        query: &[],
    },
    // -- templates/builder.rs -------------------------------------------------
    // All three routes are always mounted; while `template_builder_enabled` is
    // false each handler answers 404 (spec-17 existence hiding), noted in the
    // summaries below. The catalog/compose shapes match the registered
    // `template_extra` DTOs field-for-field (verified against
    // `CatalogBase`/`CatalogModule` serialization and the strict
    // `ComposeRequest` parser), so the rows name those schemas directly.
    Op {
        method: "get",
        path: "/templates/builder/bases",
        summary: "List the template builder base catalog (404 while the template builder is disabled)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("TemplateBuilderBasesResponse")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/builder/modules",
        summary: "List builder modules compatible with a base (404 while the template builder is disabled)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("TemplateBuilderModulesResponse")),
        query: &[q("base")],
    },
    Op {
        method: "post",
        path: "/templates/builder/compose",
        summary: "Compose a preview archive from a base and modules (404 while the template builder is disabled; template:manage scope required)",
        public: false,
        req: Req::Ref("TemplateBuilderComposeRequest"),
        ok: Success::json("200", Res::Ref("TemplateBuilderComposeResponse")),
        query: &[],
    },
    // -- prebuilds/handlers.rs --------------------------------------------------
    Op {
        method: "get",
        path: "/templates/{template_id}/presets",
        summary: "List the parameter presets of the template's active version",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&Res::Ref("TemplatePreset"))),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/{template_id}/prebuild-pools",
        summary: "List a template's prebuild pools",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&Res::Ref("PrebuildPool"))),
        query: &[],
    },
    Op {
        method: "put",
        path: "/templates/{template_id}/prebuild-pools",
        summary: "Upsert a prebuild pool for a preset of the active version",
        public: false,
        req: Req::Ref("UpsertPrebuildPool"),
        ok: Success::json("200", Res::Ref("PrebuildPool")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/{template_id}/prebuild-pools/status",
        summary: "Reconciler health of a template's prebuild pools",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&Res::Ref("PrebuildPoolStatus"))),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/templates/{template_id}/prebuild-pools/{pool_id}",
        summary: "Delete a prebuild pool and retire its live members",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "post",
        path: "/workspaces/claim-prebuild",
        summary: "Claim a matching prebuild member (cold create fallback; 409 when the template is deprecated, checked before any member is consumed)",
        public: false,
        req: Req::Ref("ClaimPrebuildRequest"),
        ok: Success::json("200", Res::Ref("Workspace")),
        query: &[],
    },
    Op {
        method: "post",
        path: "/templates/{template_id}/presets/{preset_id}/invalidate",
        summary: "Stamp a preset's durable invalidation instant: the next reconciliation sweep drains pool members created before it and refills (audited; template manage scope + update grant; 404 unknown template or preset)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("PresetInvalidationView")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/prebuilds/reconciliation",
        summary: "Read the durable deployment-wide prebuild reconciliation pause (deployment read grant; resource-allow-listed credentials fail closed)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("ReconciliationView")),
        query: &[],
    },
    Op {
        method: "put",
        path: "/prebuilds/reconciliation",
        summary: "Pause or resume prebuild reconciliation deployment-wide (audited; deployment update grant; resource-allow-listed credentials fail closed)",
        public: false,
        req: Req::Ref("ReconciliationRequest"),
        ok: Success::json("200", Res::Ref("ReconciliationView")),
        query: &[],
    },
    // -- provisioners/mod.rs: Core daemon inventory + job administration -------
    Op {
        method: "get",
        path: "/provisioners",
        summary: "Core provisioner daemon inventory (filter by org/status/q)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&Res::Ref("Provisioner"))),
        query: &[q("organization_id"), q("status"), q("q"), q("limit")],
    },
    Op {
        method: "get",
        path: "/provisioner-jobs",
        summary: "Provisioner job queue (filter by kind/status/org; keyset page)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Page(&Res::Ref("Job"))),
        query: &[
            q("kind"),
            q("status"),
            q("organization_id"),
            q("limit"),
            q("after"),
        ],
    },
    Op {
        method: "get",
        path: "/provisioner-jobs/{job}",
        summary: "Read one provisioner job (queue position + available workers)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("Job")),
        query: &[],
    },
    Op {
        method: "post",
        path: "/provisioner-jobs/{job}/cancel",
        summary: "Cooperatively cancel a provisioner job (update permission)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("Job")),
        query: &[],
    },
    Op {
        method: "patch",
        path: "/provisioner-jobs/{job}/cancel",
        summary: "Cooperatively cancel a provisioner job (PATCH alias)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("Job")),
        query: &[],
    },
    // -- terminal.rs --------------------------------------------------------------
    Op {
        method: "post",
        path: "/agents/{agent_id}/terminal/ticket",
        summary: "Mint a short-lived terminal ticket",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[
                req("ticket", Ty::Str),
                req("expires_at", Ty::Str),
                req("expires_in_seconds", Ty::Int),
            ]),
        ),
        query: &[],
    },
    Op {
        method: "get",
        path: "/agents/{agent_id}/terminal",
        summary: "Terminal WebSocket (ticket in the query)",
        public: false,
        req: Req::None,
        ok: Success::websocket(),
        query: &[],
    },
    // -- ssh.rs --------------------------------------------------------------------
    Op {
        method: "get",
        path: "/agents/{agent_id}/ssh",
        summary: "Workspace SSH WebSocket (binary frames)",
        public: false,
        req: Req::None,
        ok: Success::websocket(),
        query: &[],
    },
    Op {
        method: "get",
        path: "/agents/{agent_id}/startup-logs",
        summary: "Read an agent's startup/shutdown lifecycle logs (JSON page oldest first, or SSE follow with `follow=true`; numeric resume cursor)",
        public: false,
        req: Req::None,
        ok: Success::json("200", ARR_FREEFORM),
        query: &[q("after"), q("limit"), q("follow")],
    },
    Op {
        method: "get",
        path: "/agents/{agent_id}",
        summary: "Read one agent's full projection (state, apps, log sources, scripts, reported metadata); same shape as the agents embedded in build resources",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/agents/{agent_id}/metadata/watch",
        summary: "Watch an agent's reported metadata (SSE; every event carries the full current set with sensitive values masked)",
        public: false,
        req: Req::None,
        ok: Success::event_stream(&SSE_AGENT_METADATA),
        query: &[],
    },
    // -- portforward.rs ------------------------------------------------------------
    Op {
        method: "get",
        path: "/agents/{agent_id}/listen",
        summary: "TCP port-forward WebSocket (binary frames, tcp.v1 scoped dial)",
        public: false,
        req: Req::None,
        ok: Success::websocket(),
        query: &[q_req("port")],
    },
    Op {
        method: "get",
        path: "/agents/{agent_id}/listening-ports",
        summary: "Read the TCP ports an agent's scanner reported LISTENing (no data until it reports)",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[
                req("agent_id", Ty::Str),
                req("protocol", Ty::Str),
                req("ports", Ty::ArrAny),
                req("collected_at", Ty::Any),
                req("stale", Ty::Bool),
            ]),
        ),
        query: &[],
    },
    // -- ports_stream.rs: authorized listening-port SSE watch ----------------------
    Op {
        method: "get",
        path: "/agents/{agent_id}/listening-ports/watch",
        summary: "Watch an agent's listening TCP ports (SSE; every event carries the full current snapshot)",
        public: false,
        req: Req::None,
        ok: Success::event_stream(&SSE_LISTENING_PORTS),
        query: &[],
    },
    // -- audit/mod.rs --------------------------------------------------------------
    Op {
        method: "get",
        path: "/audit/logs",
        summary: "Audit log search",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[
                req("items", Ty::ArrAny),
                opt("next_cursor", Ty::Str),
                req("total", Ty::Int),
            ]),
        ),
        query: &[
            q("q"),
            q("limit"),
            q("page_size"),
            q("after"),
            q("next_page"),
            q("count_cap"),
            q("actor"),
            q("organization_id"),
        ],
    },
    // -- mesh.rs --------------------------------------------------------------------
    Op {
        method: "get",
        path: "/mesh/coordinate",
        summary: "Mesh coordination WebSocket (spec 08)",
        public: false,
        req: Req::None,
        ok: Success::websocket(),
        query: &[q("session_nonce")],
    },
    Op {
        method: "get",
        path: "/mesh/relaymap",
        summary: "Current relay membership map (JSON; SSE via Accept header)",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/mesh/relay-token",
        summary: "Mint a relay admission token (fork F3)",
        public: false,
        req: Req::Obj(&[
            req("node_id", Ty::Str),
            req("wg_public_key", Ty::Str),
            opt("ttl_seconds", Ty::Int),
        ]),
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/relay/ws",
        summary: "Relay edge WebSocket (spec 08, F3)",
        public: false,
        req: Req::None,
        ok: Success::websocket(),
        query: &[],
    },
    Op {
        method: "get",
        path: "/relay/latency-check",
        summary: "Relay latency probe response",
        public: false,
        req: Req::None,
        ok: Success::text(),
        query: &[],
    },
    // -- oauth2/handlers.rs: management plane -----------------------------------------
    Op {
        method: "post",
        path: "/oauth2/clients",
        summary: "Register an OAuth2 client",
        public: false,
        req: Req::Obj(&[
            req("name", Ty::Str),
            req("client_type", Ty::Str),
            req("redirect_uris", Ty::ArrStr),
            opt("icon", Ty::Str),
            opt("scopes", Ty::ArrStr),
        ]),
        ok: Success::json("201", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/oauth2/clients",
        summary: "List OAuth2 clients",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/oauth2/clients/{client_id}",
        summary: "Read one OAuth2 client",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "patch",
        path: "/oauth2/clients/{client_id}",
        summary: "Update an OAuth2 client",
        public: false,
        req: Req::Obj(&[
            req("name", Ty::Str),
            req("redirect_uris", Ty::ArrStr),
            opt("icon", Ty::Str),
            opt("grant_types", Ty::ArrStr),
            opt("scopes", Ty::ArrStr),
        ]),
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/oauth2/clients/{client_id}",
        summary: "Delete an OAuth2 client",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "post",
        path: "/oauth2/clients/{client_id}/secret",
        summary: "Rotate a confidential client's secret (returned once)",
        public: false,
        req: Req::Freeform,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    // -- oauth2/settings.rs: provider enable/registration switches ----------------
    Op {
        method: "get",
        path: "/oauth2/settings",
        summary: "Read the OAuth2 provider enable/registration switches (always mounted; the provider tree itself hides while disabled)",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[
                req("enable", Ty::Bool),
                req("allow_dynamic_registration", Ty::Bool),
            ]),
        ),
        query: &[],
    },
    Op {
        method: "put",
        path: "/oauth2/settings",
        summary: "Replace both provider switches (deployment update grant; every flip is audited)",
        public: false,
        req: Req::Obj(&[
            opt("enable", Ty::Bool),
            opt("allow_dynamic_registration", Ty::Bool),
        ]),
        ok: Success::json(
            "200",
            Res::Obj(&[
                req("enable", Ty::Bool),
                req("allow_dynamic_registration", Ty::Bool),
            ]),
        ),
        query: &[],
    },
    // -- oauth2/handlers.rs: oauth2_grants_router (subject-scoped revocation) -----
    Op {
        method: "get",
        path: "/oauth2/grants",
        summary: "List the caller's authorized applications (user_id names another subject only for the site owner)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Obj(&[req("grants", Ty::ArrAny)])),
        query: &[q("user_id")],
    },
    Op {
        method: "delete",
        path: "/oauth2/grants",
        summary: "Revoke the caller's grants to every application (codes, grant rows, backing api keys; audited)",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[req("revoked", Ty::Int), req("codes", Ty::Int)]),
        ),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/oauth2/grants/{client_id}",
        summary: "Revoke the caller's grants to one application (subject-scoped; no user_id parameter)",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[req("revoked", Ty::Int), req("codes", Ty::Int)]),
        ),
        query: &[],
    },
    // -- apps/mod.rs --------------------------------------------------------------------
    Op {
        method: "get",
        path: "/agents/{agent_id}/apps",
        summary: "List an agent's registered apps",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agents/{agent_id}/apps",
        summary: "Register an app on an agent",
        public: false,
        req: Req::Obj(&[
            req("slug", Ty::Str),
            opt("display_name", Ty::Str),
            opt("icon", Ty::Str),
            opt("command", Ty::Str),
            opt("url", Ty::Str),
        ]),
        ok: Success::json("201", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/agents/{agent_id}/apps/{slug}",
        summary: "Read one registered app",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "patch",
        path: "/agents/{agent_id}/apps/{slug}",
        summary: "Update a registered app",
        public: false,
        req: Req::Obj(&[
            opt("display_name", Ty::Str),
            opt("icon", Ty::Str),
            opt("share_level", Ty::Str),
            opt("healthcheck", Ty::Any),
            opt("open_in", Ty::Str),
            opt("hidden", Ty::Bool),
        ]),
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/agents/{agent_id}/apps/{slug}",
        summary: "Unregister an app",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "get",
        path: "/agents/{agent_id}/devcontainers",
        summary: "List an agent's devcontainers (spec 38)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("DevcontainerList")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/agents/{agent_id}/devcontainers/watch",
        summary: "Watch an agent's devcontainers (SSE)",
        public: false,
        req: Req::None,
        ok: Success::event_stream(&SSE_DEVCONTAINER),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agents/{agent_id}/devcontainers/{devcontainer_id}/recreate",
        summary: "Recreate a devcontainer (drain, replace, re-inject)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("Devcontainer")),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/agents/{agent_id}/devcontainers/{devcontainer_id}",
        summary: "Delete a devcontainer",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "get",
        path: "/workspaces/{workspace_id}/port-shares",
        summary: "List a workspace's port shares",
        public: false,
        req: Req::None,
        ok: Success::json("200", ARR_FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/workspaces/{workspace_id}/port-shares",
        summary: "Create or replace a port share",
        public: false,
        req: Req::Obj(&[
            req("agent_name", Ty::Str),
            req("port", Ty::Int),
            req("share_level", Ty::Str),
            opt("protocol", Ty::Str),
        ]),
        ok: Success {
            code: "2XX",
            alt: None,
            body: Some(FREEFORM),
        },
        query: &[],
    },
    Op {
        method: "delete",
        path: "/workspaces/{workspace_id}/port-shares/{agent_name}/{port}",
        summary: "Delete a port share",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/apps/host-token",
        summary: "Broker a signed app host token (spec 02)",
        public: false,
        req: Req::Obj(&[req("host", Ty::Str), opt("signin_token", Ty::Str)]),
        ok: Success::json("200", Res::Ref("AppHostToken")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/apps/auth-redirect",
        summary: "Browser sign-in redirect handing a single-use token to the app host",
        public: false,
        req: Req::None,
        ok: Success::redirect(),
        query: &[q_req("host"), q_req("redirect_uri")],
    },
    Op {
        method: "post",
        path: "/apps/auth-redirect",
        summary: "Form-POST variant of the sign-in redirect",
        public: false,
        req: Req::None,
        ok: Success::redirect(),
        query: &[q_req("host"), q_req("redirect_uri")],
    },
    Op {
        method: "get",
        path: "/apps/jwks.json",
        summary: "App grant verification key set (never cache)",
        public: true,
        req: Req::None,
        ok: Success::json("200", OBJ_FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agent/app-status",
        summary: "Record app statuses reported by an agent",
        public: false,
        req: Req::Obj(&[
            req("app_id", Ty::Str),
            req("state", Ty::Str),
            opt("message", Ty::Str),
            opt("uri", Ty::Str),
        ]),
        ok: Success {
            code: "200",
            alt: None,
            body: None,
        },
        query: &[],
    },
    // -- authorization/mod.rs ------------------------------------------------------------
    Op {
        method: "get",
        path: "/authorization/check",
        summary: "Check one action against one resource (query form)",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[q_req("action"), q_req("resource_type"), q("resource_id")],
    },
    Op {
        method: "post",
        path: "/authorization/check",
        summary: "Check one action against one resource (body form)",
        public: false,
        req: Req::Obj(&[
            req("action", Ty::Str),
            req("resource_type", Ty::Str),
            opt("resource_id", Ty::Str),
        ]),
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    // -- mfa/handlers.rs (mounted once the MFA service is wired; boot always wires it) --
    Op {
        method: "get",
        path: "/auth/mfa/status",
        summary: "Caller's MFA enrollment state",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/auth/mfa/enroll",
        summary: "Begin TOTP enrollment (secret returned once)",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/auth/mfa/verify",
        summary: "Verify a TOTP or recovery code",
        public: false,
        req: Req::Freeform,
        ok: Success::any("2XX", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/auth/mfa/disable",
        summary: "Disable MFA for the caller",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/auth/mfa/factors/{user_id}",
        summary: "Owner recovery: clear a user's MFA factors",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[q("include_passkeys")],
    },
    Op {
        method: "post",
        path: "/auth/mfa/passkey/begin",
        summary: "Begin a pending passkey ceremony (post-login linking)",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/auth/mfa/passkey/finish",
        summary: "Finish a pending passkey ceremony",
        public: false,
        req: Req::Freeform,
        ok: Success::any("2XX", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/auth/webauthn/passkeys",
        summary: "List the caller's passkeys",
        public: false,
        req: Req::None,
        ok: Success::json("200", ARR_FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/auth/webauthn/passkeys",
        summary: "Begin passkey registration",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/auth/webauthn/passkeys/finish",
        summary: "Finish passkey registration",
        public: false,
        req: Req::Freeform,
        ok: Success::json("201", FREEFORM),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/auth/webauthn/passkeys/{id}",
        summary: "Delete a passkey",
        public: false,
        req: Req::None,
        ok: Success::no_content(),
        query: &[],
    },
    Op {
        method: "post",
        path: "/auth/passkey/begin",
        summary: "Begin a passkey login assertion (unauthenticated)",
        public: true,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/auth/passkey/finish",
        summary: "Finish a passkey login; sets the session cookie",
        public: true,
        req: Req::Freeform,
        ok: Success::any("2XX", FREEFORM),
        query: &[],
    },
    // -- agents/handlers.rs: agent control API, nested at /agent (spec 07) --------------
    // Authenticated by agent tokens (ldv_ag_) on the bearer header.
    Op {
        method: "post",
        path: "/agent/hello",
        summary: "Agent hello handshake",
        public: false,
        req: Req::Freeform,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/agent/manifest",
        summary: "Agent manifest (scripts, apps, secrets bundle)",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/agent/gitsshkey",
        summary: "Deliver the workspace owner's current Git SSH keypair to the authenticated agent",
        public: false,
        req: Req::None,
        ok: Success::json("200", AGENT_GIT_SSH_KEY),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agent/startup",
        summary: "Report agent startup parameters",
        public: false,
        req: Req::Freeform,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agent/heartbeat",
        summary: "Agent heartbeat; returns pending control actions",
        public: false,
        req: Req::Freeform,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agent/lifecycle",
        summary: "Report an agent lifecycle state transition",
        public: false,
        req: Req::Freeform,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/agent/log-sources",
        summary: "List the agent's log sources",
        public: false,
        req: Req::None,
        ok: Success::json("200", ARR_FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agent/log-sources",
        summary: "Register an agent log source",
        public: false,
        req: Req::Freeform,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agent/logs/{source_id}",
        summary: "Append log lines to a source",
        public: false,
        req: Req::Freeform,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agent/script-timings",
        summary: "Report script execution timings",
        public: false,
        req: Req::Freeform,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agent/metadata",
        summary: "Report agent metadata",
        public: false,
        req: Req::Freeform,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agent/app-health",
        summary: "Report app health transitions",
        public: false,
        req: Req::Freeform,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agent/stats",
        summary: "Report resource stats",
        public: false,
        req: Req::Freeform,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agent/connections",
        summary: "Report connection diagnostics",
        public: false,
        req: Req::Freeform,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agent/secrets/ack",
        summary: "Acknowledge secret delivery",
        public: false,
        req: Req::Freeform,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agent/close",
        summary: "Agent final close report",
        public: false,
        req: Req::Freeform,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    // -- portforward.rs: agent listener scan report ------------------------------------
    Op {
        method: "post",
        path: "/agent/listening-ports",
        summary: "Report the TCP ports listening inside the agent",
        public: false,
        req: Req::Obj(&[req("ports", Ty::ArrAny)]),
        ok: Success::json("200", Res::Obj(&[req("ok", Ty::Bool)])),
        query: &[],
    },
    // -- external_auth/handlers.rs: per-user Git provider linking (code flow) ----------
    Op {
        method: "get",
        path: "/external-auth",
        summary: "List configured Git providers and the caller's link state",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("ListExternalAuthResponse")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/external-auth/{provider_id}",
        summary: "One Git provider's configuration and the caller's link state",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("ExternalAuthStatus")),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/external-auth/{provider_id}",
        summary: "Unlink a Git provider; revokes server-side tokens best-effort",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("DeleteExternalAuthResponse")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/external-auth/{provider_id}/authorize",
        summary: "Begin the authorization-code (PKCE) browser handshake",
        public: false,
        req: Req::None,
        ok: Success::redirect(),
        query: &[q("redirect")],
    },
    Op {
        method: "get",
        path: "/external-auth/{provider_id}/callback",
        summary: "Provider redirect target; single-use state completes the link",
        public: false,
        req: Req::None,
        ok: Success {
            code: "307",
            alt: None,
            body: None,
        },
        query: &[q("code"), q("state"), q("error")],
    },
    Op {
        method: "get",
        path: "/external-auth/{provider_id}/access-token",
        summary: "Release the caller's Git token for a host-allowed repository URL",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("AccessTokenResponse")),
        query: &[q_req("url")],
    },
    Op {
        method: "get",
        path: "/versions/{version_id}/external-auth",
        summary: "Git provider requirements a template version declares, per caller",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&Res::Ref("TemplateVersionExternalAuth"))),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templateversions/{version_id}/external-auth",
        summary: "Alias spelling of the version external-auth surface",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&Res::Ref("TemplateVersionExternalAuth"))),
        query: &[],
    },
    // -- external_auth/device.rs: RFC 8628 device-authorization linking ----------------
    Op {
        method: "get",
        path: "/external-auth/{provider_id}/device",
        summary: "Begin an RFC 8628 device-authorization link on the provider",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("ExternalAuthDevice")),
        query: &[q("redirect")],
    },
    Op {
        method: "post",
        path: "/external-auth/{provider_id}/device",
        summary: "Poll the device flow; success links the provider (RFC 8628 states answer as 400 envelopes)",
        public: false,
        req: Req::Obj(&[req("device_code", Ty::Str)]),
        ok: Success::json("200", Res::Ref("ExternalAuthDeviceExchange")),
        query: &[],
    },
    // -- connectionlog/api.rs: filtered, RBAC-scoped connection reads ----------------
    Op {
        method: "get",
        path: "/connectionlog",
        summary: "Keyset-paged connection log (owner/auditor scope; direct filters override `q`)",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[
                req(
                    "items",
                    Ty::ArrAny, // ConnectionLogView rows; every field always serialized (null when absent)
                ),
                req("next_cursor", Ty::Any),
                req("total", Ty::Int),
                req("count_cap", Ty::Int),
            ]),
        ),
        query: &[
            q("q"),
            q("limit"),
            q("after"),
            q("organization"),
            q("username"),
            q("workspace_owner"),
            q("workspace_id"),
            q("agent_id"),
            q("connection_id"),
            q("client_session_id"),
            q("method"),
            q("status"),
            q("connected_after"),
            q("connected_before"),
        ],
    },
    // -- workspace_proxy/mod.rs: self-hosted proxy regions (site RBAC) ----------------
    Op {
        method: "get",
        path: "/workspaceproxies",
        summary: "List all workspace proxies (deployment-scoped inventory, no paging)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Obj(&[req("proxies", Ty::ArrAny)])),
        query: &[],
    },
    Op {
        method: "post",
        path: "/workspaceproxies",
        summary: "Mint a workspace proxy and its one-time ldv_px_ credential (region auto-assigned when unset)",
        public: false,
        req: Req::Obj(&[
            req("name", Ty::Str),
            opt("display_name", Ty::Str),
            opt("icon", Ty::Str),
            opt("wildcard_hostname", Ty::Str),
            opt("region_id", Ty::Int),
            opt("heartbeat_ttl_seconds", Ty::Int),
        ]),
        ok: Success::json(
            "200",
            Res::Obj(&[req("proxy", Ty::Any), req("token", Ty::Str)]),
        ),
        query: &[],
    },
    Op {
        method: "get",
        path: "/workspaceproxies/{proxy}",
        summary: "Read one proxy by id or name (unknown or ungranted selector is 404)",
        public: false,
        req: Req::None,
        ok: Success::json("200", WORKSPACE_PROXY_VIEW),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/workspaceproxies/{proxy}",
        summary: "Revoke a proxy — the row and its credential die together (returns the dead row)",
        public: false,
        req: Req::None,
        ok: Success::json("200", WORKSPACE_PROXY_VIEW),
        query: &[],
    },
    // -- workspace_proxy/plane.rs: ldv_px_-authenticated registration plane ----------
    Op {
        method: "post",
        path: "/workspaceproxies/me/register",
        summary: "Bind relay facts and take the region live (credential is the identity; uniform 401 on any reject)",
        public: false,
        req: Req::Obj(&[
            opt("name", Ty::Str),
            opt("region_id", Ty::Int),
            req("endpoint_host", Ty::Str),
            opt("wss_path", Ty::Str),
            opt("stun_port", Ty::Int),
            opt("display_name", Ty::Str),
            opt("icon", Ty::Str),
            opt("wildcard_hostname", Ty::Str),
            opt("version", Ty::Str),
        ]),
        ok: Success::json("200", Res::Obj(&[req("heartbeat_ttl_seconds", Ty::Int)])),
        query: &[],
    },
    Op {
        method: "post",
        path: "/workspaceproxies/me/heartbeat",
        summary: "Keep the region inside its TTL (unregistered is 400; deregistered reports truth without refreshing)",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[
                req("heartbeat_ttl_seconds", Ty::Int),
                req("deregistered", Ty::Bool),
            ]),
        ),
        query: &[],
    },
    Op {
        method: "post",
        path: "/workspaceproxies/me/deregister",
        summary: "Take the region out of rotation, keeping the credential for the next start (idempotent)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Obj(&[req("deregistered", Ty::Bool)])),
        query: &[],
    },
    // -- workspaces/dormant.rs: manual dormancy --------------------------------------
    Op {
        method: "put",
        path: "/workspaces/{workspaceId}/dormant",
        summary: "Set manual dormancy (audited; 304 when the flag is unchanged; returns the updated workspace)",
        public: false,
        req: Req::Obj(&[req("dormant", Ty::Bool)]),
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    // -- workspaces/sharing.rs: workspace ACL (shares) --------------------------------
    Op {
        method: "get",
        path: "/workspaces/{workspaceId}/permissions",
        summary: "Read a workspace's ACL grants with the caller's management flag",
        public: false,
        req: Req::None,
        ok: Success::json("200", PERMISSIONS_VIEW),
        query: &[],
    },
    Op {
        method: "put",
        path: "/workspaces/{workspaceId}/permissions",
        summary: "Replace one principal's action set on a workspace (non-empty actions)",
        public: false,
        req: PERMISSION_MUTATION,
        ok: Success::json("200", PERMISSIONS_VIEW),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/workspaces/{workspaceId}/permissions",
        summary: "Remove listed actions, or the whole principal when actions is absent (audited)",
        public: false,
        req: PERMISSION_MUTATION,
        ok: Success::json("200", PERMISSIONS_VIEW),
        query: &[],
    },
    // -- templates/sharing.rs: template ACL --------------------------------------------
    Op {
        method: "get",
        path: "/templates/{template_id}/permissions",
        summary: "Read a template's ACL grants with the caller's management flag",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("TemplatePermissionsView")),
        query: &[],
    },
    Op {
        method: "put",
        path: "/templates/{template_id}/permissions",
        summary: "Replace one principal's action set on a template (non-empty actions)",
        public: false,
        req: Req::Ref("TemplatePermissionMutation"),
        ok: Success::json("200", Res::Ref("TemplatePermissionsView")),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/templates/{template_id}/permissions",
        summary: "Remove listed actions, or the whole principal when actions is absent (audited)",
        public: false,
        req: Req::Ref("TemplatePermissionMutation"),
        ok: Success::json("200", Res::Ref("TemplatePermissionsView")),
        query: &[],
    },
    // -- builds/timings.rs: build timeline reads ---------------------------------------
    Op {
        method: "get",
        path: "/builds/{buildId}/timings",
        summary: "Provisioner, agent-script, and connection timing spans for one build",
        public: false,
        req: Req::None,
        ok: Success::json("200", BUILD_TIMINGS),
        query: &[],
    },
    Op {
        method: "get",
        path: "/workspaces/{workspaceId}/timings",
        summary: "Timing spans for a workspace's current (or last) build",
        public: false,
        req: Req::None,
        ok: Success::json("200", BUILD_TIMINGS),
        query: &[],
    },
    // -- notify/mod.rs: deployment event-routing method --------------------------------
    Op {
        method: "put",
        path: "/notifications/templates/{notification_template}/method",
        summary: "Set a notification template's dispatch method (deployment update grant; 304 when unchanged)",
        public: false,
        req: Req::Obj(&[req("method", Ty::Str)]),
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    // -- provisioners/mod.rs: scoped provisioner keys ----------------------------------
    Op {
        method: "get",
        path: "/provisioners/keys",
        summary: "List provisioner keys (keyset paged; scoped to the caller's organizations)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Page(&Res::Ref("ProvisionerKey"))),
        query: &[q("limit"), q("after")],
    },
    Op {
        method: "post",
        path: "/provisioners/keys",
        summary: "Mint a provisioner key (token material returned once)",
        public: false,
        req: Req::Ref("CreateProvisionerKey"),
        ok: Success::json("200", Res::Ref("CreatedProvisionerKey")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/provisioners/keys/{key}",
        summary: "Read one provisioner key (never its secret material)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("ProvisionerKey")),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/provisioners/keys/{key}",
        summary: "Revoke a provisioner key (returns the dead row; audited)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("ProvisionerKey")),
        query: &[],
    },
    // -- meta.rs: secret-safe operational reads ------------------------------------------
    Op {
        method: "get",
        path: "/regions",
        summary: "Deployment region inventory with composed workspace-proxy facts",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/deployment/config",
        summary: "Deployment configuration view, redacted to secret-safe options (deployment read grant)",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/deployment/stats",
        summary: "Aggregate deployment telemetry over the trailing 15-minute window; null means not observed, never a fabricated zero (deployment:read scope + deployment read grant; 503 without a database)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("DeploymentStats")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/deployment/ssh",
        summary: "Server-driven SSH discovery settings for client-generated config (any read-scoped credential)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("SshConfigResponse")),
        query: &[],
    },
    // -- coder_agents/routes.rs (slice 4: AI provider metadata + encrypted
    // credentials). Mounted under the vertical-owned /coder-agents/v1 prefix
    // and the self-service /me prefix. Unknown, foreign, and unauthorized
    // ids all answer 404 (existence hiding); readable-but-unpermitted
    // answers 403. Every credential response is an explicit allow-list
    // summary: no secret and no ciphertext is ever returned, and the
    // write-only body DTOs fail Rust serialization rather than re-emit a
    // secret. Revision conflicts are 409.
    Op {
        method: "get",
        path: "/coder-agents/v1/ai/providers",
        summary: "Organization AI-provider collection filtered to rows the resolved vertical actor may read (explicit organization id required; read scope; next_cursor is always null and a supplied cursor answers 400)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("CoderAgentPage_AiProvider")),
        query: &[q_req("organization_id")],
    },
    Op {
        method: "post",
        path: "/coder-agents/v1/ai/providers",
        summary: "Create an organization AI provider (coder-agents create scope; resource-allow-listed PATs refused; adapter, name, model allowlist, and public-https base URL validated; audited)",
        public: false,
        req: Req::Ref("CreateAiProvider"),
        ok: Success::json("201", Res::Ref("AiProvider")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/coder-agents/v1/ai/providers/{provider_id}",
        summary: "Read provider metadata with existence-hiding RBAC (404 unknown, foreign, or unauthorized; 403 only when the row is readable but the verb is not)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("AiProvider")),
        query: &[],
    },
    Op {
        method: "patch",
        path: "/coder-agents/v1/ai/providers/{provider_id}",
        summary: "Revision-checked provider update of name, base URL, enabled, and model allowlist only (provider type and ownership immutable; 409 with expected/actual revisions when expected_revision is stale)",
        public: false,
        req: Req::Ref("UpdateAiProvider"),
        ok: Success::json("200", Res::Ref("AiProvider")),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/coder-agents/v1/ai/providers/{provider_id}",
        summary: "Revision-checked provider soft delete answering the final view (409 on stale expected_revision; audited)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("AiProvider")),
        query: &[q_req("expected_revision")],
    },
    Op {
        method: "post",
        path: "/coder-agents/v1/ai/providers/{provider_id}/credentials",
        summary: "Create an encrypted organization API key (update and read_secret grants; expected_revision 0; the write-only secret never returns — the response is the redacted summary; resource-allow-listed PATs refused)",
        public: false,
        req: Req::Ref("CredentialWrite"),
        ok: Success::json("201", Res::Ref("AiProviderCredentialSummary")),
        query: &[],
    },
    Op {
        method: "put",
        path: "/coder-agents/v1/ai/providers/{provider_id}/credentials/{credential_id}",
        summary: "Revision-checked organization-key rotation/re-encryption (expected_revision is the current credential revision; 409 on conflict; response stays secret-free)",
        public: false,
        req: Req::Ref("CredentialWrite"),
        ok: Success::json("200", Res::Ref("AiProviderCredentialSummary")),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/coder-agents/v1/ai/providers/{provider_id}/credentials/{credential_id}",
        summary: "Revision-checked organization-key revocation answering the final redacted summary (409 on stale expected_revision)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("AiProviderCredentialSummary")),
        query: &[q_req("expected_revision")],
    },
    Op {
        method: "get",
        path: "/me/ai-provider-credentials",
        summary: "The caller's personal provider-key metadata only (read_personal scope; the user id comes from the credential, never a parameter; next_cursor always null)",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Ref("CoderAgentPage_UserAiProviderCredentialSummary"),
        ),
        query: &[],
    },
    Op {
        method: "put",
        path: "/me/ai-provider-credentials/{provider_id}",
        summary: "Create or rotate the caller's personal key for one provider (update_personal scope; 201 on create, 200 on rotation; requires current membership in the provider's organization; response stays secret-free)",
        public: false,
        req: Req::Ref("CredentialWrite"),
        ok: Success::json_alt("201", "200", Res::Ref("UserAiProviderCredentialSummary")),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/me/ai-provider-credentials/{provider_id}",
        summary: "Revoke the caller's own key with a revision check, allowed even after organization-membership loss (409 on stale expected_revision)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("UserAiProviderCredentialSummary")),
        query: &[q_req("expected_revision")],
    },
    // -- firewall/handlers.rs: policy + decision trail (org surface) ---------------------
    Op {
        method: "get",
        path: "/organizations/{organization}/firewall/policy",
        summary: "Read an organization's live agent-firewall policy",
        public: false,
        req: Req::None,
        ok: Success::json("200", POLICY_VIEW),
        query: &[],
    },
    Op {
        method: "put",
        path: "/organizations/{organization}/firewall/policy",
        summary: "Publish a new firewall policy version (validated rules; agents pull by version)",
        public: false,
        req: Req::Obj(&[
            req("enabled", Ty::Bool),
            opt("default_action", Ty::Str),
            req("rules", Ty::ArrAny),
        ]),
        ok: Success::json("200", POLICY_VIEW),
        query: &[],
    },
    Op {
        method: "get",
        path: "/organizations/{organization}/firewall/policy/versions",
        summary: "Firewall policy version history (newest first, capped page)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&FIREWALL_VERSION_ROW)),
        query: &[q("limit")],
    },
    Op {
        method: "get",
        path: "/organizations/{organization}/network/sessions",
        summary: "Agent network sessions, newest first (members see their own, auditors every row)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&NETWORK_SESSION)),
        query: &[q("agent_id"), q("limit")],
    },
    Op {
        method: "get",
        path: "/organizations/{organization}/network/decisions",
        summary: "Organization-wide firewall decision trail (sequence cursor, allow/deny filter)",
        public: false,
        req: Req::None,
        ok: Success::json("200", DECISION_PAGE),
        query: &[q("after"), q("limit"), q("agent_id"), q("decision")],
    },
    Op {
        method: "get",
        path: "/agents/{agent_id}/network-decisions",
        summary: "One agent's firewall decision timeline (workspace read grant, same cursor as the org trail)",
        public: false,
        req: Req::None,
        ok: Success::json("200", DECISION_PAGE),
        query: &[q("after"), q("limit"), q("decision")],
    },
    // -- firewall/handlers.rs: agent-facing pull/report surface ---------------------------
    Op {
        method: "get",
        path: "/agent/firewall/rules",
        summary: "Pull the organization's current firewall policy (version 0/disabled/empty when never published)",
        public: false,
        req: Req::None,
        ok: Success::json("200", AGENT_FIREWALL_RULES),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agent/firewall/logs",
        summary: "Report firewall decisions for one session (bounded batch, sequence-deduplicated)",
        public: false,
        req: Req::Obj(&[
            req("session_id", Ty::Str),
            req("confined_process_name", Ty::Str),
            req("logs", Ty::ArrAny),
        ]),
        ok: Success::json("200", Res::Obj(&[req("ok", Ty::Bool)])),
        query: &[],
    },
    // -- agents/instance_identity/handlers.rs: public cloud exchange ----------------------
    Op {
        method: "post",
        path: "/agent/exchange/aws-instance-identity",
        summary: "Exchange an AWS instance-identity document for an agent session token (anonymous, cloud-verified)",
        public: true,
        req: Req::Obj(&[
            req("document", Ty::Str),
            req("signature", Ty::Str),
            opt("agent_name", Ty::Str),
        ]),
        ok: Success::json("200", EXCHANGE_SESSION_TOKEN),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agent/exchange/azure-instance-identity",
        summary: "Exchange an Azure IMDS PKCS#7 signature for an agent session token (anonymous, cloud-verified)",
        public: true,
        req: Req::Obj(&[req("signature", Ty::Str), opt("agent_name", Ty::Str)]),
        ok: Success::json("200", EXCHANGE_SESSION_TOKEN),
        query: &[],
    },
    Op {
        method: "post",
        path: "/agent/exchange/google-instance-identity",
        summary: "Exchange a GCE identity JWS for an agent session token (anonymous, cloud-verified)",
        public: true,
        req: Req::Obj(&[req("json_web_token", Ty::Str), opt("agent_name", Ty::Str)]),
        ok: Success::json("200", EXCHANGE_SESSION_TOKEN),
        query: &[],
    },
    // -- sharing_policy/handlers.rs: organization workspace-sharing policy ----------------
    Op {
        method: "get",
        path: "/organizations/{organization}/settings/workspace-sharing",
        summary: "Read the organization's workspace-sharing mode plus the derived sharing_disabled flag",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[
                req("sharing_disabled", Ty::Bool),
                req("shareable_workspace_owners", Ty::Str),
            ]),
        ),
        query: &[],
    },
    Op {
        method: "patch",
        path: "/organizations/{organization}/settings/workspace-sharing",
        summary: "Set the sharing mode (the explicit enum wins; the deprecated boolean maps true→none/false→everyone; revoking modes strip now-invalid ACLs)",
        public: false,
        req: Req::Obj(&[
            opt("shareable_workspace_owners", Ty::Str),
            opt("sharing_disabled", Ty::Bool),
        ]),
        ok: Success::json(
            "200",
            Res::Obj(&[
                req("sharing_disabled", Ty::Bool),
                req("shareable_workspace_owners", Ty::Str),
            ]),
        ),
        query: &[],
    },
];
