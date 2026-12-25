//! Scope-contract tests (scope-contract finding B).
//!
//! These tests inventory, at source level, every token-scope name the
//! server's request handlers actually enforce, and prove the central
//! catalog in [`super::store`] covers each of them:
//!
//! 1. every name a handler requires is mintable (a name in
//!    [`super::store::MINTABLE_SCOPES`], or a
//!    [`super::store::SCOPE_ALIASES`] key that canonicalizes to one);
//! 2. every required name maps to an authorization-engine pair through
//!    [`super::store::scope_pair`], so allow-list intersection understands
//!    it;
//! 3. every advertised catalog name maps, is canonical, and is unique —
//!    the RFC 9728 `scopes_supported` document is the catalog verbatim, so
//!    "the resource server accepts exactly these" stays true;
//! 4. scope arguments computed at runtime (not literals) are a small,
//!    documented set; an unreviewed dynamic site fails the build.
//!
//! # What the scanner reads
//!
//! * direct scope arguments: `require_scope("<name>")`,
//!   `require_scope(auth, "<name>")`, and the same calls through a
//!   same-file `const NAME: &str = "<literal>"` (transitively through
//!   re-exported `const NAME: &str = path::to::NAME` definitions);
//! * wrapper functions that take a `scope: &str` parameter and enforce it
//!   (apps' `authorize`, devcontainers' `authorize_agent`, scheduling's
//!   `scope_allowed`/`require_scope`): call-site literals at the scope
//!   parameter position are inventoried;
//! * inline membership tests of the shape `scope == "<name>"`
//!   (`AuthContext::require_scope` inlined).
//!
//! The search needles are built at runtime so this file's own text never
//! looks like a call site. This file is excluded from the scan (self).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::store::{MINTABLE_SCOPES, SCOPE_ALIASES, canonical_scope, scope_pair};

/// Runtime-built needles so this source never matches itself.
fn call_needle() -> String {
    format!("require_scope{}", '(')
}

fn scope_param_needle() -> String {
    format!("scope{} &str", ':')
}

fn scope_compare_needle() -> String {
    format!("scope {}= \"", '=')
}

/// Dynamic scope-argument sites reviewed and accepted. Each entry is
/// `<relative path>::<enclosing fn>`; adding one requires explaining why
/// the value cannot be a catalog literal here.
const DOCUMENTED_DYNAMIC_SITES: &[&str] = &[
    // `provisioners/keys.rs` gates key minting/revocation on the literal
    // arms "read" and "libredev:all" (both catalog members; the write arm
    // deliberately holds the full scope — see the function's doc comment)
    // and passes `action.as_str()` only for verbs the resource RBAC
    // rejects for tokens anyway (provisioner-key writes demand
    // `libredev:all` regardless).
    "provisioners/keys.rs::require_key_scope",
];

/// Catalog names with no enforcing handler literal yet. Every entry must
/// name the owning lane and its planned switch-over; this list is how the
/// catalog is allowed to lead the handlers without drifting silently.
const DOCUMENTED_PRE_PROVISIONED: &[(&str, &str)] = &[
    // The provisioner daemon plane authenticates with daemon keys at the
    // gRPC boundary, not through an HTTP bearer `require_scope` literal;
    // the catalog name exists so allow-list intersection maps the scope
    // pair a service account carries.
    (
        super::store::SCOPE_PROVISIONER_DAEMON,
        "provisioner daemon plane (key-authenticated), not an HTTP bearer literal",
    ),
    // Coder-agents vertical (slice 3): the catalog leads the routes. The
    // vertical's create/run/read-secret gates live in
    // `coder_agents::rbac::authorize_create` (a wrapper whose forwarded
    // `scope_name` parameter the scanner follows to future call sites),
    // and slice 4 mounts the routes whose literals switch these names to
    // enforced. Until then nothing may require them over HTTP.
    (
        super::store::SCOPE_CODER_AGENTS_CREATE,
        "coder-agents vertical; enforced when slice 4 mounts the route literals",
    ),
    (
        super::store::SCOPE_CODER_AGENTS_RUN,
        "coder-agents vertical; enforced when slice 4 mounts the route literals",
    ),
    (
        super::store::SCOPE_CODER_AGENTS_READ_SECRET,
        "coder-agents vertical; enforced when slice 4 mounts the route literals",
    ),
    // Runtime IdP-sync RBAC groundwork leads its API slices. The deployment
    // and organization handlers must add these exact literals when they mount
    // and then remove the corresponding pre-provisioned entries.
    (
        super::store::SCOPE_IDPSYNC_SETTINGS_READ,
        "runtime IdP-sync deployment/organization API slices; routes not mounted in RBAC groundwork",
    ),
    (
        super::store::SCOPE_IDPSYNC_SETTINGS_UPDATE,
        "runtime IdP-sync deployment/organization API slices; role-mapping delegation remains a separate assign_org_role.update check",
    ),
];
// (The personal lane's `read_personal`/`update_personal` gates were briefly
// carried by a `DOCUMENTED_SWITCHOVER` tolerance while the enforcing lane
// swapped its literals; both names are enforced today, so the scanner
// inventories them and the tolerance mechanism was retired with them.)

fn source_files() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read src tree") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

fn relative_path(path: &Path) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    path.strip_prefix(&root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// This module's own file — excluded from the scan (self-reference).
fn is_self(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| name == "scope_contract.rs")
}

/// The balanced argument text of the call whose `(` sits at `open`.
fn args_slice(src: &str, open: usize) -> &str {
    let bytes = src.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut in_char = false;
    let mut index = open;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == b'"' {
                in_string = false;
            }
        } else if in_char {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == b'\'' {
                in_char = false;
            }
        } else {
            match byte {
                b'"' => in_string = true,
                b'\'' => in_char = true,
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => {
                    depth -= 1;
                    if depth == 0 && byte == b')' {
                        return &src[open + 1..index];
                    }
                }
                _ => {}
            }
        }
        index += 1;
    }
    &src[open + 1..]
}

/// Split call arguments at top-level commas (quotes and nesting aware).
fn split_top_level(args: &str) -> Vec<&str> {
    let bytes = args.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut in_char = false;
    let mut start = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == b'"' {
                in_string = false;
            }
        } else if in_char {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == b'\'' {
                in_char = false;
            }
        } else {
            match byte {
                b'"' => in_string = true,
                b'\'' => in_char = true,
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    parts.push(&args[start..index]);
                    start = index + 1;
                }
                _ => {}
            }
        }
        index += 1;
    }
    parts.push(&args[start..]);
    parts
}

/// Every double-quoted literal inside `text` (escape aware).
fn string_literals(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let bytes = text.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'"' {
            let start = index + 1;
            index += 1;
            while index < bytes.len() {
                match bytes[index] {
                    b'\\' => index += 2,
                    b'"' => break,
                    _ => index += 1,
                }
            }
            found.push(text[start..index.min(text.len())].to_owned());
            index += 1;
            continue;
        }
        index += 1;
    }
    found
}

/// One literal argument (wrapper call sites): `"read"` alone.
fn single_string_literal(arg: &str) -> Option<String> {
    let trimmed = arg.trim();
    let mut literals = string_literals(trimmed);
    let literal = literals.pop()?;
    // Reject arguments that embed quotes in other shapes (`format!`,
    // slices, …): only a bare `"name"` counts.
    if trimmed.len() != literal.len() + 2 {
        return None;
    }
    Some(literal)
}

/// `(name, Some(literal))` for `const NAME: &str = "literal";` and
/// `(name, None)` for path-valued consts (`const NAME: &str = a::b::C;`).
fn const_definitions(src: &str) -> Vec<(String, Option<String>)> {
    let mut found = Vec::new();
    let bytes = src.as_bytes();
    let mut index = 0usize;
    while let Some(offset) = src[index..].find("const ") {
        let at = index + offset;
        index = at + 6;
        if at > 0 {
            let previous = bytes[at - 1];
            if previous.is_ascii_alphanumeric() || previous == b'_' {
                continue;
            }
        }
        let rest = &src[index..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() {
            continue;
        }
        let after_name = &rest[name.len()..];
        // `const NAME: &str = <value>;` (whitespace-tolerant after `=`).
        let Some(after_type) = after_name.strip_prefix(": &str") else {
            continue;
        };
        let Some(after_eq) = after_type.trim_start().strip_prefix('=') else {
            continue;
        };
        let value = after_eq.trim_start();
        if let Some(after_quote) = value.strip_prefix('"') {
            if let Some(end) = after_quote.find('"') {
                found.push((name, Some(after_quote[..end].to_owned())));
            }
        } else {
            let path: String = value
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ':')
                .collect();
            // Only true re-exports (`const NAME: &str = other::PATH;`) —
            // other expressions (raw strings, `include_str!(..)` …) are
            // neither literals nor re-exports and stay unrecorded.
            let terminated = value[path.len()..]
                .chars()
                .next()
                .is_some_and(|c| matches!(c, ';' | ' ' | '\n' | '\r' | '\t'));
            if !path.is_empty() && terminated {
                found.push((name, None));
            }
        }
    }
    found
}

/// `fn` name enclosing `position`, if any.
fn enclosing_fn(src: &str, position: usize) -> Option<String> {
    let head = &src[..position];
    let offset = head.rfind("fn ")?;
    let rest = &head[offset + 3..];
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

/// Byte offset of the `fn` keyword enclosing `position`.
fn enclosing_fn_start(src: &str, position: usize) -> Option<usize> {
    src[..position].rfind("fn ")
}

/// The `(start, end)` of the enclosing `fn`'s parameter list for a
/// position inside its signature (at or after the `fn` keyword).
fn parameter_span(src: &str, position: usize) -> Option<(usize, usize)> {
    let head = &src[..position];
    let fn_at = head.rfind("fn ")?;
    let open = src[fn_at..].find('(')? + fn_at;
    let bytes = src.as_bytes();
    let mut depth = 0usize;
    let mut index = open;
    while index < bytes.len() {
        match bytes[index] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((open + 1, index));
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

/// The `(start, end)` of the enclosing `fn`'s body for a position inside
/// its signature (quote-aware brace matching).
fn body_span(src: &str, params_end: usize) -> Option<(usize, usize)> {
    let open = src[params_end..].find('{')? + params_end;
    let bytes = src.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut in_char = false;
    let mut index = open;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == b'"' {
                in_string = false;
            }
        } else if in_char {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == b'\'' {
                in_char = false;
            }
        } else {
            match byte {
                b'"' => in_string = true,
                b'\'' => in_char = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((open + 1, index));
                    }
                }
                _ => {}
            }
        }
        index += 1;
    }
    None
}

/// Whether the `NAME(` occurrence at `name_start` is a definition.
fn is_definition(src: &str, name_start: usize) -> bool {
    let head = src[..name_start].trim_end();
    head.ends_with("fn")
}

/// Whether the occurrence starts a token (not `self.foo(` or
/// `require_scope_x(`).
fn starts_token(src: &str, at: usize) -> bool {
    if at == 0 {
        return true;
    }
    let previous = src.as_bytes()[at - 1];
    !(previous.is_ascii_alphanumeric() || previous == b'_' || previous == b':')
}

/// Lower-case argument names that are principals/inputs, never scopes.
/// Anything else lower-case is treated as a pass-through parameter and
/// marked dynamic.
const NON_SCOPE_ARGS: &[&str] = &[
    "auth", "state", "parts", "self", "service", "store", "db", "action",
];

/// Body markers proving a `scope: &str` parameter is enforced as a
/// bearer-token scope (not just carried, e.g. OAuth grant-scope audit
/// strings). A function with a `scope: &str` parameter whose body contains
/// none of these is not a wrapper, and its call sites are not inventoried.
const SCOPE_ENFORCEMENT_MARKERS: &[&str] = &[
    "require_scope(",
    "scope_allowed(",
    ".scopes",
    "libredev:all",
    "== scope",
    "scope ==",
    "authorization_scope(",
];

fn enforces_scope(body: &str) -> bool {
    SCOPE_ENFORCEMENT_MARKERS
        .iter()
        .any(|marker| body.contains(marker))
}

#[derive(Default)]
struct Inventory {
    /// scope name -> sites that enforce it.
    names: BTreeMap<String, Vec<String>>,
    /// `<file>::<fn>` sites whose scope argument is computed.
    dynamic: Vec<String>,
}

impl Inventory {
    fn add(&mut self, name: String, site: String) {
        self.names.entry(name).or_default().push(site);
    }
}

fn collect_file(
    path: &Path,
    src: &str,
    cross_file_consts: &BTreeMap<String, Vec<String>>,
    inventory: &mut Inventory,
) {
    let file = relative_path(path);
    let mut consts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in const_definitions(src) {
        if let Some(literal) = value {
            consts.entry(name).or_default().push(literal);
        }
    }
    let resolve_const = |name: &str| -> Vec<String> {
        if let Some(values) = consts.get(name) {
            return values.clone();
        }
        // Path-valued re-export (`const NAME: &str = other::NAME;`):
        // resolve by name across every file's literal consts.
        cross_file_consts.get(name).cloned().unwrap_or_default()
    };

    let needle = call_needle();
    let mut offset = 0usize;
    while let Some(found) = src[offset..].find(&needle) {
        let at = offset + found;
        offset = at + needle.len();
        let name_start = at;
        if !starts_token(src, name_start) || is_definition(src, name_start) {
            continue;
        }
        let open = at + needle.len() - 1;
        let args = args_slice(src, open);
        let site = format!("{file}:{}", line_of(src, at));
        for argument in split_top_level(args) {
            let trimmed = argument.trim();
            if trimmed.is_empty() || trimmed == "&self" || trimmed == "self" {
                continue;
            }
            if let Some(literal) = single_string_literal(trimmed) {
                inventory.add(literal, site.clone());
                continue;
            }
            let identifier: String = trimmed
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '&' || *c == ':')
                .collect();
            let identifier = identifier.trim_start_matches('&').to_owned();
            if identifier.is_empty() || NON_SCOPE_ARGS.contains(&identifier.as_str()) {
                continue;
            }
            // A qualified path argument (`a::b::SCOPE_NAME`) names its const
            // by the final segment; resolve it like a bare identifier.
            let identifier = identifier
                .rsplit("::")
                .next()
                .filter(|segment| !segment.is_empty())
                .unwrap_or(&identifier)
                .to_owned();
            if identifier.is_empty() || NON_SCOPE_ARGS.contains(&identifier.as_str()) {
                continue;
            }
            if identifier
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_uppercase())
            {
                // Const reference.
                let values = resolve_const(&identifier);
                if values.is_empty() {
                    inventory.dynamic.push(site.clone());
                } else {
                    for value in values {
                        inventory.add(value, site.clone());
                    }
                }
            } else {
                // Lower-case parameter: a wrapper passing its own scope
                // argument through. If the enclosing function enforces a
                // `&str` parameter of this name, its call sites are
                // inventoried by the wrapper scan below, so this is not a
                // dynamic site; anything that never resolves stays a
                // documented dynamic site.
                let forwarded = enclosing_fn_start(src, at)
                    .and_then(|fn_start| parameter_span(src, fn_start + 3))
                    .and_then(|(params_start, params_end)| {
                        let params = &src[params_start..params_end];
                        let declared = format!("{identifier}: &str");
                        params.contains(&declared).then_some(params_end)
                    })
                    .and_then(|params_end| body_span(src, params_end))
                    .is_some_and(|(body_start, body_end)| {
                        enforces_scope(&src[body_start..body_end])
                    });
                if !forwarded {
                    let enclosing = enclosing_fn(src, at).unwrap_or_else(|| "<file>".to_owned());
                    inventory.dynamic.push(format!("{file}::{enclosing}"));
                }
            }
        }
    }

    // Wrapper functions taking a `scope: &str` parameter: inventory the
    // literals at the scope position of their same-file call sites.
    let param_needle = scope_param_needle();
    let mut offset = 0usize;
    while let Some(found) = src[offset..].find(&param_needle) {
        let at = offset + found;
        offset = at + param_needle.len();
        let Some(fn_name) = enclosing_fn(src, at) else {
            continue;
        };
        if fn_name == "require_scope" {
            // Direct and method calls were handled by the needle scan.
            continue;
        }
        // Parameter position: count top-level commas before the `scope`
        // parameter inside the enclosing signature's parameter list.
        let Some((params_start, params_end)) = parameter_span(src, at) else {
            continue;
        };
        // Only enforce wrappers: the body must actually check a bearer
        // token scope (audit-label helpers like OAuth grant-scope strings
        // also take `scope: &str` but enforce nothing).
        let Some((body_start, body_end)) = body_span(src, params_end) else {
            continue;
        };
        if !enforces_scope(&src[body_start..body_end]) {
            continue;
        }
        let params = &src[params_start..params_end];
        let relative = at - params_start;
        let index = split_top_level(&params[..relative]).len() - 1;
        let call_needle_wrapper = format!("{fn_name}(");
        let mut call_offset = 0usize;
        while let Some(call_found) = src[call_offset..].find(&call_needle_wrapper) {
            let call_at = call_offset + call_found;
            call_offset = call_at + call_needle_wrapper.len();
            if !starts_token(src, call_at) || is_definition(src, call_at) {
                continue;
            }
            let open = call_at + fn_name.len();
            let args = args_slice(src, open);
            let Some(argument) = split_top_level(args).into_iter().nth(index) else {
                continue;
            };
            if let Some(literal) = single_string_literal(argument) {
                inventory.add(literal, format!("{file}:{}", line_of(src, call_at)));
            }
        }
    }

    // Inlined `scope == "<name>"` membership tests.
    let compare_needle = scope_compare_needle();
    let mut offset = 0usize;
    while let Some(found) = src[offset..].find(&compare_needle) {
        let at = offset + found;
        let rest = &src[at + compare_needle.len()..];
        offset = at + compare_needle.len();
        if !starts_token(src, at) {
            continue;
        }
        if let Some(end) = rest.find('"') {
            inventory.add(
                rest[..end].to_owned(),
                format!("{file}:{}", line_of(src, at)),
            );
        }
    }
}

fn line_of(src: &str, position: usize) -> usize {
    src[..position].lines().count()
}

#[test]
fn every_required_scope_literal_is_mintable_and_mapped() {
    let mut inventory = Inventory::default();
    let mut all_const_literals: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let files: Vec<(PathBuf, String)> = source_files()
        .into_iter()
        .filter(|path| !is_self(path))
        .map(|path| {
            let text = std::fs::read_to_string(&path).expect("read source file");
            (path, text)
        })
        .collect();
    // Cross-file const literals first, so path-valued re-exports resolve.
    for (_, text) in &files {
        for (name, value) in const_definitions(text) {
            if let Some(literal) = value {
                all_const_literals.entry(name).or_default().push(literal);
            }
        }
    }
    for (path, text) in &files {
        collect_file(path, text, &all_const_literals, &mut inventory);
    }

    // Escape hatch for scanner debugging: `SCOPE_CONTRACT_DEBUG=1` dumps
    // the raw inventory before the assertions run.
    if std::env::var_os("SCOPE_CONTRACT_DEBUG").is_some() {
        for (name, sites) in &inventory.names {
            eprintln!("INV {name}: {sites:?}");
        }
        eprintln!("DYNAMIC: {:?}", inventory.dynamic);
    }

    // Every path-valued const resolves to at least one literal somewhere.
    for (_, text) in &files {
        for (name, value) in const_definitions(text) {
            if value.is_none() {
                assert!(
                    all_const_literals.contains_key(&name),
                    "const `{name}` has a path value that never resolves to a literal"
                );
            }
        }
    }

    // Sanity: the scanner is not silently blind.
    for expected in [
        "read",
        "update",
        "template:manage",
        "token:manage",
        "audit_log:read",
        "workspace:update",
        "workspace:create",
        "workspace:start",
        "workspace:stop",
        "connection:use",
        "user:manage",
        "oauth2_app:manage",
        "file:create",
        "deployment:update",
        "organization:manage",
    ] {
        assert!(
            inventory.names.contains_key(expected),
            "scanner failed to inventory `{expected}`, a required scope of the shipped handlers: {:?}",
            inventory.names.keys().collect::<Vec<_>>()
        );
    }

    for (name, sites) in &inventory.names {
        let canonical = canonical_scope(name);
        assert!(
            MINTABLE_SCOPES.contains(&canonical)
                || SCOPE_ALIASES.iter().any(|(alias, _)| alias == name),
            "handler-required scope `{name}` is not mintable (required at {sites:?})"
        );
        assert!(
            scope_pair(canonical).is_some(),
            "handler-required scope `{name}` has no authorization-engine mapping (required at {sites:?})"
        );
    }

    // The converse direction: every advertised catalog name is either
    // enforced by some handler literal (directly or via an alias that
    // canonicalizes to it) or documented above as deliberately
    // pre-provisioned. This is what keeps the RFC 9728 `scopes_supported`
    // advertisement from drifting ahead of the resource server silently.
    for name in MINTABLE_SCOPES {
        let enforced = inventory
            .names
            .keys()
            .any(|required| canonical_scope(required) == *name);
        assert!(
            enforced
                || DOCUMENTED_PRE_PROVISIONED
                    .iter()
                    .any(|(pre, _)| pre == name),
            "catalog name `{name}` is advertised but enforced by no handler \
             and not documented as pre-provisioned"
        );
    }
    // Pre-provisioned documentation stays honest: a name stops being
    // pre-provisioned the moment a handler requires it.
    for (pre, note) in DOCUMENTED_PRE_PROVISIONED {
        let enforced = inventory
            .names
            .keys()
            .any(|required| canonical_scope(required) == *pre);
        assert!(
            !enforced,
            "`{pre}` is now enforced by a handler ({note}); drop it from DOCUMENTED_PRE_PROVISIONED"
        );
    }

    let mut undocumented: Vec<&String> = inventory
        .dynamic
        .iter()
        .filter(|site| !DOCUMENTED_DYNAMIC_SITES.contains(&site.as_str()))
        .collect();
    undocumented.sort();
    undocumented.dedup();
    assert!(
        undocumented.is_empty(),
        "unreviewed dynamic scope argument sites: {undocumented:?} \
         (add a justified entry to DOCUMENTED_DYNAMIC_SITES)"
    );
}

#[test]
fn catalog_names_are_canonical_unique_and_mapped() {
    for scope in MINTABLE_SCOPES {
        assert_eq!(canonical_scope(scope), *scope);
        assert!(scope_pair(scope).is_some(), "`{scope}` is unmapped");
    }
    let unique: std::collections::HashSet<&&str> = MINTABLE_SCOPES.iter().collect();
    assert_eq!(unique.len(), MINTABLE_SCOPES.len());
}

#[test]
fn alias_targets_are_canonical_and_aliases_stay_unadvertised() {
    for (alias, canonical) in SCOPE_ALIASES {
        assert!(
            !MINTABLE_SCOPES.contains(alias),
            "alias `{alias}` must not be advertised as a catalog name"
        );
        assert!(
            MINTABLE_SCOPES.contains(canonical),
            "alias `{alias}` must canonicalize into the catalog"
        );
        assert_eq!(canonical_scope(alias), *canonical);
        assert!(
            scope_pair(alias).is_some(),
            "alias `{alias}` must map for credentials minted before the rename"
        );
    }
}
