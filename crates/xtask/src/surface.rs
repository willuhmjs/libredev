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
    /// Raw request bytes (upload routes).
    Bytes,
    Obj(&'static [Field]),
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
    pub body: Option<Res>,
}

impl Success {
    const fn json(code: &'static str, body: Res) -> Self {
        Self {
            code,
            body: Some(body),
        }
    }
    const fn no_content() -> Self {
        Self {
            code: "204",
            body: None,
        }
    }
    /// Server-Sent Events stream; `item` describes each event's `data` JSON.
    const fn sse(item: Res) -> Self {
        Self {
            code: "200",
            body: Some(item),
        }
    }
    /// Server-Sent Events stream rendered with a `text/event-stream` content
    /// type (spec 21 section 2.2 realtime streams).
    const fn event_stream(item: &'static Res) -> Self {
        Self {
            code: "200",
            body: Some(Res::Sse(item)),
        }
    }
    /// WebSocket upgrade: 101 with no documented message schema.
    const fn websocket() -> Self {
        Self {
            code: "101",
            body: None,
        }
    }
    /// 302 browser handoff; no JSON body.
    const fn redirect() -> Self {
        Self {
            code: "302",
            body: None,
        }
    }
    const fn binary() -> Self {
        Self {
            code: "200",
            body: None,
        }
    }
    const fn text() -> Self {
        Self {
            code: "200",
            body: None,
        }
    }
    const fn any(code: &'static str, body: Res) -> Self {
        Self {
            code,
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
pub static USER: Res = Res::Freeform;
pub static PAGE_FREEFORM: Res = Res::Page(&FREEFORM);
pub static ARR_FREEFORM: Res = Res::Arr(&FREEFORM);
pub static OBJ_FREEFORM: Res = Res::Obj(&[]);

/// Items-plus-total list envelope used by the templates and audit surfaces.
static LIST_BODY: &[Field] = &[req("items", Ty::ArrAny), req("total", Ty::Int)];

/// Item schema for the workspace event SSE (spec 21 section 2.2).
static SSE_WORKSPACE_EVENT: Res = Res::Ref("WorkspaceEvent");
static SSE_DEVCONTAINER: Res = Res::Ref("Devcontainer");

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
        summary: "Sectioned deployment health report (spec 17 section 2.2)",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("HealthReport")),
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
        summary: "Create a user",
        public: false,
        req: Req::Obj(&[
            req("username", Ty::Str),
            req("email", Ty::Str),
            opt("name", Ty::Str),
            opt("password", Ty::Str),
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
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "post",
        path: "/organizations/{organization}/members",
        summary: "Add a member to an organization",
        public: false,
        req: Req::Obj(&[req("user_id", Ty::Str), req("roles", Ty::ArrStr)]),
        ok: Success::json("201", FREEFORM),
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
        method: "delete",
        path: "/organizations/{organization}/members/{user}",
        summary: "Remove a member from an organization",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "put",
        path: "/organizations/{organization}/members/{user}/roles",
        summary: "Replace a member's organization roles",
        public: false,
        req: Req::Obj(&[req("roles", Ty::ArrStr)]),
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/organizations/{organization}/groups",
        summary: "List an organization's groups",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Obj(&[req("groups", Ty::ArrAny)])),
        query: &[],
    },
    Op {
        method: "post",
        path: "/organizations/{organization}/groups",
        summary: "Create a group",
        public: false,
        req: Req::Obj(&[
            req("name", Ty::Str),
            opt("display_name", Ty::Str),
            opt("avatar_url", Ty::Str),
        ]),
        ok: Success::json("201", FREEFORM),
        query: &[],
    },
    // -- quotas/mod.rs: quota policies and per-user quota state --------------
    Op {
        method: "get",
        path: "/organizations/{organization}/quotas",
        summary: "List an organization's quota policy rows",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Arr(&Res::Ref("QuotaPolicy"))),
        query: &[],
    },
    Op {
        method: "put",
        path: "/organizations/{organization}/quotas",
        summary: "Upsert a member's quota allowance",
        public: false,
        req: Req::Ref("UpdateQuotaPolicy"),
        ok: Success::json("200", Res::Ref("QuotaPolicy")),
        query: &[],
    },
    Op {
        method: "get",
        path: "/users/{user}/quota",
        summary: "A user's effective quota state in an organization",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Ref("QuotaPolicy")),
        query: &[q_req("organization_id")],
    },
    Op {
        method: "get",
        path: "/users/{user}/workspace-quota",
        summary: "Per-workspace quota state for a user",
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
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/groups/{group}",
        summary: "Read one group",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "patch",
        path: "/groups/{group}",
        summary: "Update a group",
        public: false,
        req: Req::Obj(&[
            opt("name", Ty::Str),
            opt("display_name", Ty::Str),
            opt("avatar_url", Ty::Str),
        ]),
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "delete",
        path: "/groups/{group}",
        summary: "Delete a group",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/groups/{group}/members",
        summary: "List group members",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "put",
        path: "/groups/{group}/members",
        summary: "Replace the group membership",
        public: false,
        req: Req::Obj(&[req("users", Ty::ArrStr)]),
        ok: Success::json("200", FREEFORM),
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
        summary: "Mark inbox rows read",
        public: false,
        req: Req::Obj(&[req("ids", Ty::ArrStr)]),
        ok: Success::json("200", Res::Obj(&[req("updated", Ty::Int)])),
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
        req: Req::Obj(&[req("ids", Ty::ArrStr)]),
        ok: Success::json("200", Res::Obj(&[req("updated", Ty::Int)])),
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
        summary: "Create a workspace (and its initial start build)",
        public: false,
        req: Req::Ref("CreateWorkspaceRequest"),
        ok: Success::json("201", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/workspaces",
        summary: "List workspaces (cursor page)",
        public: false,
        req: Req::None,
        ok: Success::json("200", PAGE_FREEFORM),
        query: &[q("limit"), q("after"), q("owner"), q("name")],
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
        path: "/builds/{buildId}/resources",
        summary: "List provisioned resources of one build (embedded agents)",
        public: false,
        req: Req::None,
        ok: Success::json("200", ARR_FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/builds/{buildId}/logs",
        summary: "Build log stream (SSE; events carry JobLog JSON)",
        public: false,
        req: Req::None,
        ok: Success::sse(Res::Ref("JobLog")),
        query: &[],
    },
    // -- templates/handlers.rs --------------------------------------------------
    Op {
        method: "post",
        path: "/files",
        summary: "Upload a template archive or module file (raw body)",
        public: false,
        req: Req::Bytes,
        ok: Success::json("201", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates",
        summary: "List visible templates",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Obj(LIST_BODY)),
        query: &[],
    },
    Op {
        method: "post",
        path: "/templates",
        summary: "Create a template",
        public: false,
        req: Req::Obj(&[
            req("name", Ty::Str),
            opt("organization_name", Ty::Str),
            opt("display_name", Ty::Str),
            opt("description", Ty::Str),
        ]),
        ok: Success::json("201", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/{template_id}",
        summary: "Read one template",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/{template_id}/versions",
        summary: "List a template's versions",
        public: false,
        req: Req::None,
        ok: Success::json("200", Res::Obj(LIST_BODY)),
        query: &[],
    },
    Op {
        method: "post",
        path: "/templates/{template_id}/versions",
        summary: "Create a template version (starts its import job)",
        public: false,
        req: Req::Freeform,
        ok: Success::json("201", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/{template_id}/versions/{version_id}",
        summary: "Read one template version",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/versions/{version_id}",
        summary: "Read one template version (canonical flat read)",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "put",
        path: "/templates/{template_id}/versions/active",
        summary: "Activate a template version",
        public: false,
        req: Req::Freeform,
        ok: Success::json("200", FREEFORM),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/examples",
        summary: "List the bundled example templates",
        public: false,
        req: Req::None,
        ok: Success::json(
            "200",
            Res::Obj(&[req("examples", Ty::ArrAny), req("total", Ty::Int)]),
        ),
        query: &[],
    },
    Op {
        method: "get",
        path: "/templates/examples/{example_id}",
        summary: "Read one example template",
        public: false,
        req: Req::None,
        ok: Success::json("200", FREEFORM),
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
        summary: "Claim a matching prebuild member (cold create fallback)",
        public: false,
        req: Req::Ref("ClaimPrebuildRequest"),
        ok: Success::json("200", Res::Ref("Workspace")),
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
];
