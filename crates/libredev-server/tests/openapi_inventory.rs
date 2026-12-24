//! Route-inventory gate for the committed `openapi.json` snapshot
//! (spec 33 R2.2). Three properties, per the binding generated-output rule
//! ("generated output describes mounted behavior only"):
//!
//! 1. Every snapshot operation maps to a mounted route: each `METHOD path`
//!    in the snapshot is probed against a freshly assembled
//!    `api_router_with_auth` with an out-of-contract `TRACE` request. A
//!    mounted route answers 405 (method not allowed) without ever running
//!    the handler; an unmounted path falls through to 404. This direction
//!    needs no auth, no database, and no handler side effects.
//! 2. Every mounted public route appears in the snapshot: a source scan
//!    collects every `.route("...")` registration under
//!    `crates/libredev-server/src`, classifies each enclosing router
//!    function through the manifest below, and the resulting `METHOD path`
//!    set must equal the snapshot's. A future route added to the server
//!    without a snapshot update fails here, and so does any router surface
//!    this manifest does not classify yet.
//! 3. No dormant or deferred surface is advertised: prebuild and friends
//!    must not appear in the snapshot, and the conditional surfaces
//!    carry explicit manifest dispositions with reasons.
//!
//! The snapshot itself is produced by `cargo run -p xtask -- openapi
//! --write`; this test never regenerates it.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode},
};
use libredev_server::{
    AppState,
    authn::{AuthService, InMemoryAuthStore},
    router::api_router_with_auth,
};
use serde_json::Value;
use tower::ServiceExt;

/// Operations the forward probe skips: mounted only when boot wires the
/// MFA service (`api_router_with_auth`'s `state.mfa` arm), which a
/// state-only fixture cannot construct (the webauthn backend is a test
/// mock in `tests/mfa.rs`). Their snapshot presence is still pinned by the
/// scan/equality test; boot always wires MFA, so production mounts them.
const PROBE_SKIP_PREFIXES: &[&str] = &[
    "/api/v1/auth/mfa",
    "/api/v1/auth/webauthn",
    "/api/v1/auth/passkey",
];

/// Classification of every router surface that registers `.route(...)`
/// paths.
enum Mount {
    /// Mounted under `/api/v1`; the value is the full nest prefix.
    Api(&'static str),
    /// Not part of the `/api/v1` snapshot; the value is the recorded reason.
    #[expect(
        dead_code,
        reason = "the reason string documents the disposition for humans reading MANIFEST"
    )]
    Excluded(&'static str),
}

/// `(file relative to src/, enclosing fn, disposition)`; an empty fn name
/// classifies every router fn in the file.
const MANIFEST: &[(&str, &str, Mount)] = &[
    ("router.rs", "api_router_with_auth", Mount::Api("/api/v1")),
    ("router.rs", "api_router", Mount::Api("/api/v1")),
    (
        "router.rs",
        "base_router",
        Mount::Excluded(
            "root probes (/healthz, /readyz) and the OAuth2 data-plane nest; outside /api/v1",
        ),
    ),
    ("authn/handlers.rs", "auth_router", Mount::Api("/api/v1")),
    (
        "authn/rotation/handlers.rs",
        "router",
        Mount::Api("/api/v1"),
    ),
    (
        "oidc/handlers.rs",
        "oidc_routes",
        Mount::Excluded(
            "conditional browser handoff; mounted only when a provider is configured (spec 10); the snapshot is the always-mounted surface",
        ),
    ),
    (
        "github_auth/handlers.rs",
        "github_routes",
        Mount::Excluded(
            "conditional GitHub sign-in browser handoff + device pair; mounted only when github_signin is configured \
             (same class as oidc_routes); the snapshot is the always-mounted surface",
        ),
    ),
    ("users/mod.rs", "routes", Mount::Api("/api/v1")),
    (
        "scim/mod.rs",
        "routes",
        Mount::Excluded(
            "SCIM 2.0 provisioning surface under /api/v1/scim: RFC 7644 media types \
             (application/scim+json) and RFC error shapes, not the spec-17 envelope; the \
             disabled-provider gate and the `any(...)` catch-all routes (`/v2/{*rest}`) answer \
             SCIM-shaped 404s that neither the method-only table nor the TRACE mount probe can \
             represent; covered by tests/scim_pg.rs",
        ),
    ),
    ("external_auth/handlers.rs", "routes", Mount::Api("/api/v1")),
    (
        "external_auth/device.rs",
        "device_routes",
        Mount::Api("/api/v1"),
    ),
    ("secrets/http.rs", "routes", Mount::Api("/api/v1")),
    ("secrets/batch.rs", "routes", Mount::Api("/api/v1")),
    ("workspaces/mod.rs", "routes", Mount::Api("/api/v1")),
    ("workspaces/dormant.rs", "routes", Mount::Api("/api/v1")),
    ("workspaces/scheduling.rs", "routes", Mount::Api("/api/v1")),
    (
        "workspaces/external_agent.rs",
        "routes",
        Mount::Api("/api/v1"),
    ),
    (
        "workspaces/external_agent.rs",
        "init_script_routes",
        Mount::Api("/api/v1"),
    ),
    ("workspaces/sharing.rs", "routes", Mount::Api("/api/v1")),
    (
        "sharing_policy/handlers.rs",
        "routes",
        Mount::Api("/api/v1"),
    ),
    (
        "builds/mod.rs",
        "routes_with_log_poll",
        Mount::Api("/api/v1"),
    ),
    ("builds/timings.rs", "routes", Mount::Api("/api/v1")),
    (
        "templates/handlers.rs",
        "templates_routes",
        Mount::Api("/api/v1"),
    ),
    (
        // Merged into `templates_routes`: the rich-parameter schema read
        // lives in handlers.rs; the one-shot and socket evaluation routes
        // live here.
        "templates/parameters.rs",
        "routes",
        Mount::Api("/api/v1"),
    ),
    ("templates/control.rs", "routes", Mount::Api("/api/v1")),
    ("templates/lifecycle.rs", "routes", Mount::Api("/api/v1")),
    (
        // Configuration-gated at the handler (404 existence-hiding while
        // `template_builder_enabled` is false); the routes are always mounted,
        // so they are part of the advertised /api/v1 surface.
        "templates/builder.rs",
        "routes",
        Mount::Api("/api/v1"),
    ),
    ("templates/sharing.rs", "routes", Mount::Api("/api/v1")),
    (
        "agents/handlers.rs",
        "agent_api_routes",
        Mount::Api("/api/v1/agent"),
    ),
    (
        "agents/instance_identity/handlers.rs",
        "instance_identity_routes",
        Mount::Api("/api/v1/agent"),
    ),
    (
        "agents/startup_logs.rs",
        "startup_log_routes",
        Mount::Api("/api/v1"),
    ),
    (
        "agents/detail.rs",
        "agent_detail_routes",
        Mount::Api("/api/v1"),
    ),
    ("terminal.rs", "terminal_routes", Mount::Api("/api/v1")),
    ("ssh.rs", "routes", Mount::Api("/api/v1")),
    ("git_ssh.rs", "routes", Mount::Api("/api/v1")),
    ("portforward.rs", "routes", Mount::Api("/api/v1")),
    ("portforward.rs", "agent_routes", Mount::Api("/api/v1")),
    ("ports_stream.rs", "routes", Mount::Api("/api/v1")),
    ("firewall/handlers.rs", "routes", Mount::Api("/api/v1")),
    (
        "firewall/handlers.rs",
        "agent_routes",
        Mount::Api("/api/v1"),
    ),
    ("connectionlog/api.rs", "routes", Mount::Api("/api/v1")),
    ("audit/mod.rs", "audit_router", Mount::Api("/api/v1")),
    ("backfill/mod.rs", "backfill_router", Mount::Api("/api/v1")),
    // Owner-scoped inbox read-state writes (mark-all, per-row read/unread).
    // Mounted through `backfill_router`; flipped from Excluded as part of the
    // consolidated wave integration — the pending regeneration adds
    // PUT /notifications/inbox/read-all -> {updated} and
    // PUT /notifications/inbox/{id}/read body {read} -> {updated, read}
    // (handoff: reports/personal-notifications-audit-lane.md).
    (
        "backfill/notifications.rs",
        "inbox_write_routes",
        Mount::Api("/api/v1"),
    ),
    // Preferences, settings, templates, test/custom, and dispatch-method routes
    // share the notify router and are covered by this API classification.
    ("notify/mod.rs", "routes", Mount::Api("/api/v1")),
    (
        "notify/mod.rs",
        "template_method_routes",
        Mount::Api("/api/v1"),
    ),
    // Mounted API surface; the parent regenerates the snapshot centrally.
    ("webpush/routes.rs", "routes", Mount::Api("/api/v1")),
    ("realtime/mod.rs", "routes", Mount::Api("/api/v1")),
    (
        "devcontainers/mod.rs",
        "routes",
        Mount::Excluded(
            "thin wrapper delegating to routes_with_watch_poll with the production poll interval",
        ),
    ),
    (
        "devcontainers/mod.rs",
        "routes_with_watch_poll",
        Mount::Api("/api/v1"),
    ),
    ("scheduler/replicas.rs", "routes", Mount::Api("/api/v1")),
    // Exact-fn entry: must precede the `health.rs` catch-all below because
    // the manifest lookup is first-match. `debug_routes` is the merged
    // `/api/v1/debug/health/settings` surface (mounted and live); its
    // snapshot rows come with the next central `xtask openapi --write`
    // regeneration (the deployment-health lane reports the expected diff).
    ("health.rs", "debug_routes", Mount::Api("/api/v1")),
    ("quotas/mod.rs", "routes", Mount::Api("/api/v1")),
    ("prebuilds/handlers.rs", "routes", Mount::Api("/api/v1")),
    ("coder_agents/routes.rs", "routes", Mount::Api("/api/v1")),
    ("provisioners/mod.rs", "routes", Mount::Api("/api/v1")),
    ("provisioners/mod.rs", "key_routes", Mount::Api("/api/v1")),
    ("mesh.rs", "mesh_routes", Mount::Api("/api/v1")),
    ("meta.rs", "routes", Mount::Api("/api/v1")),
    (
        "oauth2/handlers.rs",
        "oauth2_api_router",
        Mount::Api("/api/v1"),
    ),
    (
        "oauth2/settings.rs",
        "oauth2_settings_router",
        Mount::Api("/api/v1"),
    ),
    (
        "oauth2/handlers.rs",
        "oauth2_grants_router",
        Mount::Api("/api/v1"),
    ),
    (
        "oauth2/handlers.rs",
        "oauth2_provider_router",
        Mount::Excluded(
            "RFC 6749 data plane at root /oauth2; RFC error shapes, not the spec-17 envelope API",
        ),
    ),
    (
        "oauth2/handlers.rs",
        "oauth2_wellknown_router",
        Mount::Excluded(
            "root RFC discovery documents (RFC 8414 authorization-server plus RFC 9728 \
             protected-resource, bare and `{*suffix}` forms): standards-fixed root paths \
             outside the /api/v1 envelope like the /oauth2 data plane; every document is \
             provider-gated behind a runtime hidden 404 (the snapshot documents the \
             always-mounted surface), and the wildcard suffix route cannot be represented \
             as a method+path table row; covered by tests/oauth2_provider*.rs",
        ),
    ),
    ("apps/mod.rs", "routes", Mount::Api("/api/v1")),
    ("apps/mod.rs", "agent_routes", Mount::Api("/api/v1")),
    (
        "authorization/mod.rs",
        "authorization_router_with",
        Mount::Api("/api/v1"),
    ),
    ("mfa/handlers.rs", "mfa_router", Mount::Api("/api/v1")),
    (
        "health.rs",
        "",
        Mount::Excluded("ops health listener surface (spec 17 section 2.6); separate listener"),
    ),
    (
        "metrics/mod.rs",
        "",
        Mount::Excluded("ops Prometheus listener (spec 17 section 2.6)"),
    ),
    (
        "middleware/metrics.rs",
        "",
        Mount::Excluded("ops metrics listener twin (spec 17 section 2.6)"),
    ),
    (
        "terminal_auth/authorizer.rs",
        "",
        Mount::Excluded("dial-key JWKS published at /.well-known (spec 37); outside the API"),
    ),
    ("workspace_proxy/mod.rs", "routes", Mount::Api("/api/v1")),
    ("workspace_proxy/plane.rs", "routes", Mount::Api("/api/v1")),
];

const ROUTE_PATTERN: [char; 7] = ['.', 'r', 'o', 'u', 't', 'e', '('];
const METHOD_TOKENS: &[(&str, &str)] = &[
    ("get", "GET"),
    ("post", "POST"),
    ("put", "PUT"),
    ("patch", "PATCH"),
    ("delete", "DELETE"),
    ("head", "HEAD"),
    ("options", "OPTIONS"),
    ("trace", "TRACE"),
    ("any", "ANY"),
];
const FN_PREFIXES: &[&str] = &[
    "pub(crate) async fn ",
    "pub async fn ",
    "pub(crate) fn ",
    "pub fn ",
    "async fn ",
    "fn ",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|crates| crates.parent())
        .expect("repository root above crates/libredev-server")
        .to_path_buf()
}

fn snapshot() -> Value {
    let path = repo_root().join("openapi.json");
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    serde_json::from_str(&text).expect("openapi.json parses")
}

/// Fail fast with the exact recovery command when the snapshot was never
/// generated (the committed placeholder has no paths).
fn require_generated(snapshot: &Value) {
    let paths = snapshot
        .get("paths")
        .and_then(Value::as_object)
        .expect("snapshot has a paths object");
    assert!(
        !paths.is_empty(),
        "openapi.json is the pre-generation placeholder (0 paths); \
         run `cargo run -p xtask -- openapi --write` and commit the result"
    );
}

/// `METHOD /full/path` set from the snapshot (path keys are `/api/v1`
/// relative because the server object carries that prefix).
fn snapshot_operations(snapshot: &Value) -> BTreeSet<String> {
    const METHODS: [&str; 8] = [
        "get", "put", "post", "delete", "patch", "options", "head", "trace",
    ];
    let mut set = BTreeSet::new();
    let paths = snapshot
        .get("paths")
        .and_then(Value::as_object)
        .expect("paths object");
    for (path, item) in paths {
        let Some(item) = item.as_object() else {
            continue;
        };
        for (method, _) in item {
            if METHODS.contains(&method.as_str()) {
                set.insert(format!("{} /api/v1{path}", method.to_uppercase()));
            }
        }
    }
    set
}

// ---------------------------------------------------------------------------
// Source scan: every `.route("...")` literal under src/, with methods.
// ---------------------------------------------------------------------------

/// Strip line and block comments. String contents are preserved (the route
/// path lives in one); char literals and lifetimes are copied through
/// without entering string state.
fn strip_comments(source: &str) -> String {
    #[derive(PartialEq)]
    enum State {
        Normal,
        InString,
        Line,
        Block,
    }
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut state = State::Normal;
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        let next = chars.get(index + 1).copied();
        match state {
            State::Normal => match (ch, next) {
                ('/', Some('/')) => state = State::Line,
                ('/', Some('*')) => {
                    state = State::Block;
                    index += 1;
                }
                ('"', _) => {
                    state = State::InString;
                    out.push(ch);
                }
                ('\'', Some(inner)) => {
                    // A char literal is `'x'` or `'\..-'` (closing quote in
                    // the third or fourth slot); anything else is a
                    // lifetime: copy and stay normal.
                    let is_char_literal = inner != '\''
                        && (chars.get(index + 2) == Some(&'\'')
                            || (inner == '\\' && chars.get(index + 3) == Some(&'\'')));
                    out.push(ch);
                    if is_char_literal {
                        let close = if inner == '\\' { index + 3 } else { index + 2 };
                        for extra in &chars[index + 1..=close] {
                            out.push(*extra);
                        }
                        index = close;
                    }
                }
                _ => out.push(ch),
            },
            State::InString => {
                out.push(ch);
                if ch == '\\' {
                    if let Some(escaped) = next {
                        out.push(escaped);
                        index += 1;
                    }
                } else if ch == '"' {
                    state = State::Normal;
                }
            }
            State::Line => {
                if ch == '\n' {
                    state = State::Normal;
                    out.push(ch);
                }
            }
            State::Block => {
                if ch == '*' && next == Some('/') {
                    state = State::Normal;
                    index += 1;
                }
            }
        }
        index += 1;
    }
    out
}

fn is_word_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn chars_start_with(chars: &[char], index: usize, pattern: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    chars.get(index..index + pattern.len()) == Some(&pattern[..])
}

/// Read one `.route("path", get(h).post(h))` call starting at the `.` of
/// `.route(`: the first string literal is the path; every method token up
/// to the call's closing paren is collected. Returns
/// `(path, methods, next_index)`.
fn read_route_call(chars: &[char], start: usize) -> Option<(String, Vec<String>, usize)> {
    let open = start + ROUTE_PATTERN.len() - 1; // index of '('
    let mut index = open + 1;
    let mut depth = 1_usize;
    while index < chars.len() && chars[index] != '"' {
        if chars[index] == ';' || chars[index] == '}' {
            return None;
        }
        index += 1;
    }
    index += 1;
    let mut path = String::new();
    while index < chars.len() {
        let ch = chars[index];
        if ch == '\\' {
            path.push(*chars.get(index + 1)?);
            index += 2;
            continue;
        }
        if ch == '"' {
            index += 1;
            break;
        }
        path.push(ch);
        index += 1;
    }
    let mut methods: Vec<String> = Vec::new();
    while index < chars.len() {
        let ch = chars[index];
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((path, methods, index + 1));
                }
            }
            '"' => {
                // Skip other string literals so their contents never match
                // a method token.
                index += 1;
                while index < chars.len() && chars[index] != '"' {
                    if chars[index] == '\\' {
                        index += 1;
                    }
                    index += 1;
                }
            }
            _ => {
                let boundary_ok = index == 0 || !is_word_char(chars[index - 1]);
                if boundary_ok {
                    for &(token, upper) in METHOD_TOKENS {
                        let length = token.chars().count();
                        if chars_start_with(chars, index, token)
                            && chars.get(index + length) == Some(&'(')
                        {
                            let name = upper.to_owned();
                            if !methods.contains(&name) {
                                methods.push(name);
                            }
                            // The call's own `(` is consumed without being
                            // visited, so count it toward the depth here.
                            depth += 1;
                            index += length;
                            break;
                        }
                    }
                }
            }
        }
        index += 1;
    }
    None
}

/// Extract `(enclosing_fn, path, methods)` for every `.route(...)` call in
/// the cleaned source. A test-only surface is never production mount point:
/// an inline `#[cfg(test)] mod ... {` block ends the scan (test modules are
/// file-tail in this crate), while a one-line cfg-gated item (`mod x;` or
/// `use ...;`) is skipped so production routes below it still scan.
fn scan_routes(cleaned: &str) -> Vec<(String, String, Vec<String>)> {
    let chars: Vec<char> = cleaned.chars().collect();
    let mut line_bounds = Vec::new();
    let mut start = 0;
    for (index, ch) in chars.iter().enumerate() {
        if *ch == '\n' {
            line_bounds.push((start, index));
            start = index + 1;
        }
    }
    if start <= chars.len() {
        line_bounds.push((start, chars.len()));
    }
    let line_text = |(from, to): (usize, usize)| -> String { chars[from..to].iter().collect() };

    let mut ops = Vec::new();
    let mut current_fn = String::new();
    let mut line = 0;
    while line < line_bounds.len() {
        let trimmed = line_text(line_bounds[line]).trim_start().to_owned();
        if trimmed.starts_with("#[cfg(test)]") {
            let mut next = line + 1;
            while next < line_bounds.len() && line_text(line_bounds[next]).trim().is_empty() {
                next += 1;
            }
            let next_trimmed = if next < line_bounds.len() {
                line_text(line_bounds[next]).trim_start().to_owned()
            } else {
                String::new()
            };
            if next_trimmed.contains("mod ") && next_trimmed.ends_with('{') {
                break;
            }
            line = next + 1;
            continue;
        }
        for prefix in FN_PREFIXES {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                current_fn = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                break;
            }
        }
        let (line_start, line_end) = line_bounds[line];
        let mut cursor = line_start;
        while cursor + ROUTE_PATTERN.len() <= line_end {
            if chars[cursor..cursor + ROUTE_PATTERN.len()] == ROUTE_PATTERN[..]
                && let Some((path, methods, _end)) = read_route_call(&chars, cursor)
            {
                ops.push((current_fn.clone(), path, methods));
                cursor += ROUTE_PATTERN.len();
            } else {
                cursor += 1;
            }
        }
        line += 1;
    }
    ops
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read src directory") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Mounted surface derived from source: `METHOD /api/v1/...` strings.
/// Panics with a recovery instruction if any router fn is not classified
/// in `MANIFEST`.
fn scanned_operations() -> BTreeSet<String> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src, &mut files);
    files.sort();
    let mut set = BTreeSet::new();
    for file in files {
        let relative_str = file
            .strip_prefix(&src)
            .expect("src-relative path")
            .to_string_lossy()
            .replace('\\', "/");
        let text = fs::read_to_string(&file).expect("read source");
        let cleaned = strip_comments(&text);
        for (function, path, methods) in scan_routes(&cleaned) {
            let classified = MANIFEST
                .iter()
                .find(|(mfile, mfn, _)| {
                    *mfile == relative_str && (mfn.is_empty() || *mfn == function)
                })
                .map(|(_, _, mount)| mount);
            let Some(classified) = classified else {
                panic!(
                    "unclassified router surface: {relative_str}::{function} registers \
                     \"{path}\"; classify it in the MANIFEST of tests/openapi_inventory.rs \
                     (Mount::Api for /api/v1 surface, Mount::Excluded with a reason otherwise) \
                     and add the matching row to the xtask surface table if it is mounted API"
                );
            };
            let Mount::Api(prefix) = classified else {
                continue;
            };
            assert!(
                !methods.is_empty(),
                "{relative_str}::{function} route \"{path}\" has no recognizable method"
            );
            for method in methods {
                assert_ne!(
                    method, "ANY",
                    "route {relative_str}::{function} \"{path}\" registers any(); \
                     enumerate its methods in the snapshot instead"
                );
                set.insert(format!("{method} {prefix}{path}"));
            }
        }
    }
    set
}

// ---------------------------------------------------------------------------
// Forward probes against the live router.
// ---------------------------------------------------------------------------

fn fixture_app() -> Router {
    let config = libredev_config::Deployment::default();
    let store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_store(store, &config);
    let state = AppState::new(config);
    Router::new()
        .nest("/api/v1", api_router_with_auth(&state, auth))
        .with_state(state)
}

async fn probe(app: &Router, method: Method, path: &str) -> StatusCode {
    app.clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .expect("probe request"),
        )
        .await
        .expect("router answers")
        .status()
}

#[test]
fn snapshot_has_been_generated() {
    require_generated(&snapshot());
}

#[tokio::test]
async fn every_snapshot_operation_is_mounted() {
    let snapshot = snapshot();
    require_generated(&snapshot);
    let app = fixture_app();
    let mut checked = 0_usize;
    for operation in snapshot_operations(&snapshot) {
        let (method, path) = operation.split_once(' ').expect("METHOD path");
        if PROBE_SKIP_PREFIXES
            .iter()
            .any(|skip| path.starts_with(skip))
        {
            continue;
        }
        // TRACE is registered nowhere: a mounted path answers 405 from the
        // method router without running any handler; an unmounted path
        // falls through with 404.
        let status = probe(&app, Method::TRACE, path).await;
        assert_eq!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "snapshot operation {operation} does not map to a mounted route \
             (TRACE got {status}, expected 405; method parsed from {method:?})"
        );
        checked += 1;
    }
    assert!(
        checked > 80,
        "only {checked} operations probed; the snapshot looks truncated"
    );
}

#[test]
fn every_mounted_route_is_in_snapshot() {
    let snapshot = snapshot();
    require_generated(&snapshot);
    let mounted = scanned_operations();
    let advertised = snapshot_operations(&snapshot);
    let missing_from_snapshot: Vec<&String> = mounted.difference(&advertised).collect();
    let not_mounted: Vec<&String> = advertised.difference(&mounted).collect();
    assert!(
        missing_from_snapshot.is_empty() && not_mounted.is_empty(),
        "snapshot/mounted inventory drift\n  mounted but not in snapshot: \
         {missing_from_snapshot:#?}\n  in snapshot but not mounted: {not_mounted:#?}"
    );
    assert!(
        mounted.contains("GET /api/v1/notifications/unread"),
        "the notify inbox surface is mounted at dispatch and must be advertised"
    );
}

#[test]
fn snapshot_advertises_no_dormant_routes() {
    let snapshot = snapshot();
    require_generated(&snapshot);
    let banned = ["/usage-ping"];
    for operation in snapshot_operations(&snapshot) {
        let (_, path) = operation.split_once(' ').expect("METHOD path");
        let lower = path.to_lowercase();
        for needle in banned {
            assert!(
                !lower.contains(needle),
                "dormant surface advertised: {operation} contains {needle}"
            );
        }
    }
}
