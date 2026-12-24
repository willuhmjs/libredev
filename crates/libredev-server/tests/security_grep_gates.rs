//! Spec 18 section 6 grep gates (R5 hardening lane).
//!
//! Three executable gates over the checked-in source, no compilation or DB:
//!
//! 1. [`system_bypass_call_sites_have_grant_rows`] - every
//!    `as_system_restricted` subsystem named at a production call site must
//!    have rows in `SYSTEM_GRANTS` (spec 18 item 17 / spec 03 synthetic
//!    roles). The known `schedules` gap is pinned as an explicit baseline so
//!    it cannot silently grow; any other grant-less marker fails the build.
//! 2. [`no_user_input_interpolation_in_sql_builders`] - `format!`-built SQL
//!    may only interpolate `SCREAMING_SNAKE` constants (column projections,
//!    visibility predicates). Anything that smells like a runtime value is a
//!    finding unless baselined with a reason.
//! 3. [`no_security_lint_escapes`] - bans `#[allow]`/`#[expect]` of any lint
//!    whose name contains `security`, bans the literal `security-ist` escape
//!    hatch, and requires every `unsafe_code` allow to carry a `reason =`.
//!
//! The scanners are deliberately line-based and conservative: they exist to
//! flag *new* problems, and every baseline entry is an explicit, reviewable
//! list with a file path.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

/// Workspace root computed from the crate this test lives in
/// (`crates/libredev-server` -> repo root).
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

/// Collect `crates/*/src/**/*.rs`. Integration tests, target, and site are
/// out of scope: these gates police production code paths.
fn production_sources(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let crates_dir = root.join("crates");
    let mut crate_dirs: Vec<PathBuf> = fs::read_dir(&crates_dir)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", crates_dir.display()))
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.is_dir())
        .collect();
    crate_dirs.sort();
    for crate_dir in crate_dirs {
        let src = crate_dir.join("src");
        if src.is_dir() {
            collect_rs(&src, &mut files);
        }
    }
    assert!(
        files.len() > 40,
        "source walk found only {} files; the gate would silently pass",
        files.len()
    );
    files
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .expect("read_dir")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_rs(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn repo_relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// True for a line that is only a comment (doc or plain) once trimmed.
fn is_comment(line: &str) -> bool {
    line.trim_start().starts_with("//")
}

/// Subsystems actually granted by `SYSTEM_GRANTS` in the authorization
/// system module, parsed from the tuple table.
fn parse_system_grants(system_rs: &str) -> BTreeSet<String> {
    let start = system_rs
        .find("const SYSTEM_GRANTS")
        .expect("SYSTEM_GRANTS table exists");
    let block = &system_rs[start..start + system_rs[start..].find("];").expect("table end")];
    let mut names = BTreeSet::new();
    let mut rest = block;
    while let Some(idx) = rest.find("(\"") {
        rest = &rest[idx + 2..];
        match rest.find('"') {
            Some(end) => {
                names.insert(rest[..end].to_owned());
                rest = &rest[end..];
            }
            None => break,
        }
    }
    names
}

/// Resolve subsystem names from call sites in one file. `as_system_restricted`
/// takes a `&'static str`, so sites are either literals or a same-file
/// `const NAME: &str = "...";`.
fn call_sites_in(relative: &str, text: &str) -> Vec<(usize, String)> {
    let mut sites = Vec::new();
    let mut in_test_module = false;
    for (index, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("#[cfg(test)]") {
            in_test_module = true;
        }
        if in_test_module || is_comment(line) {
            continue;
        }
        let mut search_from = 0usize;
        while let Some(found) = line[search_from..].find("as_system_restricted(") {
            let at = search_from + found;
            search_from = at + 1;
            let after = &line[at + "as_system_restricted(".len()..];
            if after.starts_with(')') || after.contains("subsystem:") {
                continue; // declaration or doc-shaped line
            }
            let Some(close) = after.find(')') else {
                panic!(
                    "{relative}:{}: multi-line as_system_restricted call; update the scanner",
                    index + 1
                );
            };
            let argument = after[..close].trim();
            let resolved = if let Some(literal) = argument.strip_prefix('"') {
                literal
                    .strip_suffix('"')
                    .unwrap_or_else(|| panic!("bad literal at {relative}:{}", index + 1))
                    .to_owned()
            } else if !argument.is_empty()
                && argument
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                resolve_const(text, argument).unwrap_or_else(|| {
                    panic!("unresolved const {argument} at {relative}:{}", index + 1)
                })
            } else {
                panic!(
                    "non-literal as_system_restricted argument {argument:?} at {relative}:{}",
                    index + 1
                );
            };
            sites.push((index + 1, resolved));
        }
    }
    sites
}

fn resolve_const(text: &str, name: &str) -> Option<String> {
    let declaration = format!("const {name}");
    let start = text.find(&declaration)?;
    let line_end = text[start..]
        .find('\n')
        .map_or(text.len(), |offset| start + offset);
    let line = &text[start..line_end];
    let literal_start = line.find('"')?;
    let relative_end = line[literal_start + 1..].find('"')?;
    Some(line[literal_start + 1..literal_start + 1 + relative_end].to_owned())
}

#[test]
fn system_bypass_call_sites_have_grant_rows() {
    let root = workspace_root();
    let sources = production_sources(&root);
    let system_path = root.join("crates/libredev-server/src/authorization/system.rs");
    let system_text = fs::read_to_string(&system_path).expect("authorization/system.rs");
    let granted = parse_system_grants(&system_text);
    assert!(
        granted.contains("dormancy"),
        "SYSTEM_GRANTS must keep the documented dormancy rows"
    );

    let mut cited: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for file in &sources {
        let text = fs::read_to_string(file).expect("read source");
        let relative = repo_relative(&root, file);
        for (line, subsystem) in call_sites_in(&relative, &text) {
            cited
                .entry(subsystem)
                .or_default()
                .push(format!("{relative}:{line}"));
        }
    }
    assert!(
        cited.contains_key("schedules"),
        "the scheduler bypass marker must be visible to this gate; if the \
         marker was renamed, spec 18 item 17 requires updating this test: {cited:?}"
    );

    // Every call-site subsystem now carries grant rows (the `schedules`
    // rows landed with the boot wave); the gate is exact-match from here,
    // so any unseeded subsystem is a regression.
    let gaps: BTreeSet<&str> = cited
        .keys()
        .filter(|subsystem| !granted.contains(subsystem.as_str()))
        .map(String::as_str)
        .collect();
    let expected: BTreeSet<&str> = BTreeSet::new();
    assert_eq!(
        gaps, expected,
        "SYSTEM_GRANTS coverage drift. New grant-less subsystems are a spec \
         18 item 17 violation. Fix by adding rows to \
         crates/libredev-server/src/authorization/system.rs SYSTEM_GRANTS, or \
         update KNOWN_UNSEEDED only with a reviewed handoff. call sites: {cited:?}"
    );
}

#[test]
fn bypass_marker_has_exactly_one_definition() {
    let root = workspace_root();
    let mut definitions = Vec::new();
    for file in production_sources(&root) {
        let text = fs::read_to_string(&file).expect("read source");
        let relative = repo_relative(&root, &file);
        for (index, line) in text.lines().enumerate() {
            if !is_comment(line)
                && line.contains("fn as_system_restricted")
                && line.contains("pub ")
            {
                definitions.push(format!("{relative}:{}", index + 1));
            }
        }
    }
    assert_eq!(
        definitions.len(),
        1,
        "spec 18 item 17: exactly one spelling of the bypass marker is allowed: \
         {definitions:?}"
    );
    assert!(
        definitions[0].starts_with("crates/libredev-server/src/authorization/system.rs"),
        "the marker must stay defined in authorization/system.rs: {definitions:?}"
    );
}

/// Pull every `{...}` interpolation name out of a `format!`-style call text
/// (top-level braces, ignoring `{{` escapes). Stops a name at `:` so
/// `{value:?}` yields `value`.
fn interpolations(call: &str) -> Vec<String> {
    let mut names = Vec::new();
    let chars: Vec<char> = call.chars().collect();
    let mut index = 0usize;
    while index < chars.len() {
        if chars[index] != '{' {
            index += 1;
            continue;
        }
        if chars.get(index + 1) == Some(&'{') {
            index += 2;
            continue;
        }
        let mut name = String::new();
        index += 1;
        while index < chars.len() && !matches!(chars[index], '}' | ':') {
            name.push(chars[index]);
            index += 1;
        }
        names.push(name.trim().to_owned());
        if chars.get(index) == Some(&'}') {
            index += 1;
        }
    }
    names
}

fn is_compile_time_identity(name: &str) -> bool {
    !name.is_empty()
        && !name.contains(char::is_lowercase)
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// `(file, line, interpolation)` findings for every format!-built SQL whose
/// interpolations are not compile-time constants.
fn sql_interpolation_findings(root: &Path) -> Vec<(String, usize, String)> {
    const SQL_KEYWORDS: [&str; 6] = [
        "SELECT ",
        "UPDATE ",
        "INSERT INTO",
        "DELETE FROM",
        "CREATE DATABASE",
        "DROP DATABASE",
    ];
    let mut findings = Vec::new();
    for file in production_sources(root) {
        let text = fs::read_to_string(&file).expect("read source");
        let relative = repo_relative(root, &file);
        let lines: Vec<&str> = text.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            if is_comment(line) {
                continue;
            }
            let is_query_call = line.contains("sqlx::query") && line.contains("format!");
            // Formats kept at arm's length from the query call (`let sql =
            // format!(...)`) are caught by the SQL keyword census.
            let is_standalone_format = line.contains("format!(") && !line.contains("sqlx::query");
            if !is_query_call && !is_standalone_format {
                continue;
            }
            let call = balanced_call(&lines, index);
            if !call.contains("format!") {
                continue;
            }
            if is_standalone_format && !SQL_KEYWORDS.iter().any(|kw| call.contains(kw)) {
                continue;
            }
            for name in interpolations(&call) {
                if !is_compile_time_identity(&name) {
                    findings.push((relative.clone(), index + 1, name));
                }
            }
        }
    }
    findings
}

/// Join lines from `start` until the first paren pair opened on `start`
/// closes, so multi-line calls are analysed as one unit.
fn balanced_call(lines: &[&str], start: usize) -> String {
    let mut call = String::new();
    let mut depth = 0i32;
    let mut started = false;
    for line in &lines[start..] {
        for ch in line.chars() {
            call.push(ch);
            match ch {
                '(' => {
                    depth += 1;
                    started = true;
                }
                ')' if started => depth -= 1,
                _ => {}
            }
        }
        call.push('\n');
        if started && depth <= 0 {
            break;
        }
    }
    call
}

#[test]
fn no_user_input_interpolation_in_sql_builders() {
    // Every baseline entry is a reviewed site: which file, how many
    // findings it may produce, and which interpolation names are allowed
    // there. Values themselves must always travel as $n binds.
    // - libredev-db/src/testutil.rs: TestPg admin DDL over generated database
    //   names; `validate_db_name` whitelists the identifier shape before each
    //   use and the query calls carry sqlx's AssertSqlSafe.
    // - backfill/insights.rs: interpolates one of two *literal* fragment
    //   constants ("" or " AND ... = $3") selected at runtime, then binds the
    //   value with $3.
    // - backfill/users.rs: dynamic SET/WHERE clauses assembled exclusively
    //   from fixed `"column = $N"` fragments; only the bind index number is
    //   interpolated, and the final query carries AssertSqlSafe. MIG lane
    //   owns these files; this baseline exists so any *other* offender still
    //   fails the gate. Count 3: the UPDATE SET join, plus the two fixed
    //   `EXISTS (SELECT ... $N)` organization-membership conditions (the
    //   tenant-visibility one landed with the backfill list-users work,
    //   same posture, membership ids bound).
    // - scim/store.rs: `{predicate}` is the compiled SCIM filter from
    //   scim/filter.rs, which emits only closed-set column expressions and
    //   operator literals around `$n` placeholders; every user value travels
    //   in `binds` (LIKE wildcards escaped before binding) and the fallback
    //   is the literal `"true"`. The `{}` pair is the numeric LIMIT/OFFSET
    //   bind index computed from `binds.len()` (same shape as backfill/users).
    // - secrets/store.rs: each `{}` site interpolates `vault_visibility()`,
    //   which returns one of the two fixed `&'static` visibility predicates
    //   (VAULT_VISIBILITY / VAULT_OWNER_VISIBILITY), both fully `$1`/`$2`
    //   parameterized; `{source_filter}` is one of two fixed literal
    //   fragments selected by a bool (backfill/insights posture).
    // - templates/store.rs: `{guard}` is one of two fixed literal guard
    //   fragments selected by the `archived` bool (backfill/insights
    //   posture), protecting the active-version race inside the UPDATE.
    let baseline: BTreeMap<&str, (usize, BTreeSet<&str>)> = BTreeMap::from([
        (
            "crates/libredev-db/src/testutil.rs",
            (3, BTreeSet::from(["name"])),
        ),
        (
            "crates/libredev-server/src/backfill/insights.rs",
            (
                4,
                BTreeSet::from(["org_builds", "org_agents", "org_logs", "org_users"]),
            ),
        ),
        (
            "crates/libredev-server/src/backfill/users.rs",
            (3, BTreeSet::from(["", "index"])),
        ),
        (
            "crates/libredev-server/src/scim/store.rs",
            (4, BTreeSet::from(["", "predicate"])),
        ),
        (
            "crates/libredev-server/src/secrets/store.rs",
            (6, BTreeSet::from(["", "source_filter"])),
        ),
        (
            "crates/libredev-server/src/templates/store.rs",
            (1, BTreeSet::from(["guard"])),
        ),
    ]);

    let root = workspace_root();
    let findings = sql_interpolation_findings(&root);
    let mut offenders: Vec<String> = Vec::new();
    let mut per_file: BTreeMap<String, usize> = BTreeMap::new();
    for (file, line, name) in &findings {
        let allowed = baseline.get(file.as_str());
        match allowed {
            Some((_, names)) if names.contains(name.as_str()) => {
                *per_file.entry(file.clone()).or_default() += 1;
            }
            _ => offenders.push(format!("{file}:{line} interpolates {{{name}}} into SQL")),
        }
    }
    assert!(
        offenders.is_empty(),
        "SQL injection gate: user-shaped interpolation reached a SQL builder. \
         Only SCREAMING_SNAKE consts or fixed literal fragments may be \
         formatted into SQL; values must use $n binds: {offenders:?}"
    );
    for (file, (count, _)) in &baseline {
        let seen = per_file.get(*file).copied().unwrap_or_default();
        assert_eq!(
            seen, *count,
            "SQL gate baseline drift for {file}: baseline expects {count} \
             reviewed sites, source now has {seen}. Shrink or extend the \
             baseline with review."
        );
    }
}

#[test]
fn no_security_lint_escapes() {
    // Baseline: `unsafe_code` allows without `reason =` that predate this
    // gate. New ones must carry a machine-readable reason, and none of these
    // may grow.
    const UNJUSTIFIED_UNSAFE_BASELINE: &[&str] =
        &["crates/libredev-provisioner-terraform/src/runner.rs"];

    let root = workspace_root();
    let mut security_escapes: Vec<String> = Vec::new();
    let mut unjustified_unsafe: BTreeSet<String> = BTreeSet::new();
    let mut literal_hatch: Vec<String> = Vec::new();
    for file in production_sources(&root) {
        let text = fs::read_to_string(&file).expect("read source");
        let relative = repo_relative(&root, &file);
        for (index, line) in text.lines().enumerate() {
            if line.contains("security-ist") {
                literal_hatch.push(format!("{relative}:{}", index + 1));
            }
            let trimmed = line.trim_start();
            let is_allow = trimmed.starts_with("#[allow(") || trimmed.starts_with("#![allow(");
            let is_expect = trimmed.starts_with("#[expect(") || trimmed.starts_with("#![expect(");
            if !is_allow && !is_expect {
                continue;
            }
            let payload = attribute_payload(&text, index);
            let lint_list = strip_reason(&payload);
            for lint in lint_list.split([',', ' ']) {
                let lint = lint.trim();
                if lint.to_ascii_lowercase().contains("security") {
                    security_escapes.push(format!("{relative}:{} suppresses {lint}", index + 1));
                }
            }
            let unsafe_allow = lint_list
                .split([',', ' '])
                .any(|lint| matches!(lint.trim(), "unsafe" | "unsafe_code"));
            if unsafe_allow && is_allow && !payload.contains("reason") {
                unjustified_unsafe.insert(relative.clone());
            }
        }
    }
    assert!(
        literal_hatch.is_empty(),
        "the literal `security-ist` escape hatch must never appear: {literal_hatch:?}"
    );
    assert!(
        security_escapes.is_empty(),
        "no lint suppression naming `security` is allowed (spec 18 grep gate): \
         {security_escapes:?}"
    );
    let expected: BTreeSet<String> = UNJUSTIFIED_UNSAFE_BASELINE
        .iter()
        .map(|path| (*path).to_owned())
        .collect();
    assert_eq!(
        unjustified_unsafe, expected,
        "every #[allow(unsafe_code)] must carry `reason = \"...\"` unless it is \
         baselined; drift in either direction needs review: found {unjustified_unsafe:?}"
    );
}

/// Extract a `#[allow(...)]`/`#[expect(...)]` payload spanning lines from the
/// attribute's opening line index, balanced over parens (comments inside
/// attributes are not expected in this tree).
fn attribute_payload(text: &str, start_line: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut payload = String::new();
    let mut depth = 0i32;
    for line in &lines[start_line..] {
        for ch in line.chars() {
            if ch == '(' {
                depth += 1;
                if depth > 1 {
                    payload.push(ch);
                }
            } else if ch == ')' {
                depth -= 1;
                if depth == 0 {
                    return payload;
                }
                payload.push(ch);
            } else if depth >= 1 {
                payload.push(ch);
            }
        }
        payload.push(' ');
    }
    payload
}

/// Remove `reason = "..."` (and any `feature = "..."` style key = value) so
/// only lint names remain for keyword scanning.
fn strip_reason(payload: &str) -> String {
    let mut out = String::new();
    let mut rest = payload;
    while let Some(eq) = rest.find('=') {
        out.push_str(&rest[..eq]);
        let after = &rest[eq + 1..];
        let Some(quote) = after.find('"') else { break };
        let after_quote = &after[quote + 1..];
        let Some(close) = after_quote.find('"') else {
            break;
        };
        rest = &after_quote[close + 1..];
    }
    out.push_str(rest);
    out
}

#[test]
fn no_seedable_rng_outside_test_fixtures() {
    // Spec 18 item 1: entropy comes from the OS only; deterministic key
    // generation is banned outside test fixtures (item 16 as well). OS
    // consumers live in several crates (agent jitter, mesh identities), so
    // the enforced invariant is the deterministic-seeding ban: nothing in
    // production code may seed an RNG or derive keys from fixed seeds.
    // The ban spells the RNG constructors literally: deterministic
    // key-*derivation* APIs from secret root material (ha/dial_keys,
    // ha mesh_tokens, git_ssh wire rendering) must therefore not carry RNG
    // constructor names — `from_seed`/`from_entropy` are reserved for
    // `SeedableRng`-shaped seeding so any sighting stays a real finding.
    const BANNED: &[&str] = &["SeedableRng", "from_seed(", "from_entropy("];
    let root = workspace_root();
    let mut violations: Vec<String> = Vec::new();
    for file in production_sources(&root) {
        let text = fs::read_to_string(&file).expect("read source");
        let relative = repo_relative(&root, &file);
        let mut in_test_module = false;
        for (index, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("#[cfg(test)]") {
                in_test_module = true;
            }
            if in_test_module || is_comment(line) {
                continue;
            }
            for banned in BANNED {
                if line.contains(banned) {
                    violations.push(format!("{relative}:{} uses {banned}", index + 1));
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "deterministic RNG seeding reached production code (spec 18 items 1 \
         and 16): move entropy behind libredev_crypto::rng or gate it behind \
         a reviewed test-fixture module: {violations:?}"
    );
}
