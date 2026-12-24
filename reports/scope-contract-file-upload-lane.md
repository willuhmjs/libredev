# Scope contract & file-upload authorization lane

Owns: the `upload_file` portion of `crates/libredev-server/src/templates/handlers.rs`,
`crates/libredev-server/src/authn/{store,handlers,mod}.rs`, the new
`crates/libredev-server/src/authn/scope_contract.rs`, the OAuth discovery
surface's dependency on the catalog (read-only), and this report.
No feature handler other than `upload_file` was edited; no generated file,
OpenAPI surface, migration, or Rust client/type file was touched. Nothing was
committed or pushed.

## Finding A — `POST /files` had no create gate

`upload_file` previously ran `resolve_store` and multipart parsing before any
scope/RBAC check: any authenticated principal (including read-only PATs)
could persist up to 64 MiB of chosen bytes.

New `require_file_create(state, auth)` runs as the **first statement** of
`upload_file`, before the body is parsed or stored:

1. **Verb gate.** `file:create` (new catalog name) passes; `template:manage`
   is accepted as the documented compatibility alias (CLI/builder publishers
   upload template archives with the manage scope they already hold — see
   `reports/template-builder-lane.md` and `site/src/lib/api/template-builder.ts`).
   `libredev:all` (sessions, owners) passes via `AuthContext::require_scope`.
   Everything else — including bare tokens — gets `403` without the request
   body ever being parsed (pinned by tests that send an otherwise-`400`
   request shape and observe `403`).
2. **Creation-time allow-list rule, fail closed.** A credential carrying
   `resource:<uuid>` allow-list entries is always denied: a brand-new file id
   can never pre-exist in that list, and the engine's `Scope::permits`
   answers the id-less creation question from its action side alone (see
   `authorization/model.rs` `Scope::permits`), so the engine alone would NOT
   deny it. The deny is explicit here and documented.
3. **Engine check.** `Action::Create` on `Resource::new("file").with_owner(user)`
   through the standard `Authz::from_state(..).resolve_user(..)` funnel with
   `actor.scope = auth.authorization_scope()` and the creator-floor
   `Grant::allow(Level::User, "file", "*", None)` — mirroring the existing
   `authorize_file_access` read pattern.

Documented consequence: **service accounts** (`AuthMethod::None`) always carry
an engine scope (`AuthContext::authorization_scope`), so their scope NAMES
constrain uploads — they need `file:create` (or `libredev:all`) in their scope
list even without an allow-list.

Unchanged: multipart field validation, 64 MiB body limit, content-addressed
dedup (per `(hash, created_by)`), existence-hiding reads, and the creator /
template-update read floors in `authorize_file_access`.

Tests (`templates/handlers.rs`): `upload_gate_rejects_credentials_without_an_upload_scope`
(empty, `read`, `workspace:update`, `audit_log:read`, unrelated manage scopes),
`upload_gate_accepts_the_upload_scope_and_documented_alias`
(`file:create` alone, `template:manage` alias, owner, `libredev:all`),
`upload_gate_denies_resource_restricted_credentials` (even a restricted
`libredev:all` owner token — fail closed), `upload_gate_keeps_dedup_and_creator_reads_working`,
`upload_gate_is_creator_scoped_across_organizations` (foreign upload `201`s
into its own creator namespace; each user's foreign reads stay `404`). The
test module gained a multi-user fixture (`users_app`); `member_app` delegates
to it unchanged.

## Finding B — the mintable catalog disagreed with the handlers

Catalog before: `libredev:all, read, workspace:{create,update,start,stop},
template:manage, user:manage, token:manage, audit:read, connection:use,
provisioner:daemon, oauth2_app:manage` — it advertised `audit:read`, which no
handler requires (the audit lane requires `audit_log:read`,
`audit/api.rs`), and omitted `update` (required by
`firewall/handlers.rs:293`, `sharing_policy/handlers.rs:72`, and the
`apps`/`devcontainers` per-resource helpers) and `file:create`.

### Centralized vocabulary (`authn/store.rs`)

The catalog, per-scope constants, `scope_pair`, and the alias table now live
in one section of `authn/store.rs` (single source of truth).
`authn/mod.rs` re-exports `store::MINTABLE_SCOPES`; the RFC 9728
`protected_resource_metadata` (`oauth2/service.rs`) advertises it unchanged,
and its docstring claim ("exactly the scope names the resource server
accepts") is now machine-proven by the contract test. `templates::handlers::SCOPE_TEMPLATE_MANAGE`
is now a re-export of the central constant (the scanner resolves
path-valued const re-exports across files).

### Exact catalog changes

| name | change | `scope_pair` mapping |
| --- | --- | --- |
| `update` | **added** (mintable) | `(*, update)` |
| `file:create` | **added** (mintable) | `("file", create)` — resource matches `FILE_RESOURCE` |
| `deployment:read` | **added** (pre-provisioned) | `("deployment", read)` |
| `deployment:update` | **added** (pre-provisioned) | `("deployment", update)` |
| `audit_log:read` | replaces `audit:read` as the advertised name (Coder-compatible, matches `audit/api.rs`) | `("audit_log", read)` |
| `audit:read` | removed from the catalog; kept as a **mint-time alias** and kept in `scope_pair` | `("audit_log", read)` |
| everything else | unchanged | unchanged |

### Compatibility behavior (deliberate, tested)

- **Already-minted tokens are never rewritten.** Stored `audit:read` tokens
  keep their exact `(audit_log, read)` intersection through `scope_pair`
  (test: `audit_alias_keeps_legacy_tokens_intersecting_and_stays_unadvertised`).
- **Requests naming the alias mint canonically** (`canonical_scopes`
  resolves `SCOPE_ALIASES` then validates against the catalog): a PAT request
  for `["audit:read"]` stores `["audit_log:read"]`; unknown names stay `400`
  (test: `legacy_audit_alias_mints_canonically_and_derives_forward`).
- **Deriving from a legacy parent works:** the `create_pat` subset check now
  compares canonicalized names, so a parent still storing `audit:read` can
  derive `audit_log:read`; widening is still `403`.
- **A request token of literal `audit:read` still gets `403` at the audit
  endpoint** (unchanged; pinned by the existing `audit/api.rs` test at
  lines ~698–707, which this lane did not edit). No require-scope-level alias
  was added on purpose: minting canonicalizes, requesting does not.
- Catalog additions (`update`, `file:create`, `deployment:*`) can only widen
  what MAY be minted; no existing credential's evaluation changes.

### `deployment:read` / `deployment:update` (scheduling lane request)

Per `reports/scheduling-authorization-lane.md`: the quiet-hours PUT requires
`libredev:all` only because `deployment:update` was not mintable. Both names
are now mintable and mapped to the site-scoped `deployment` pseudo-resource
(`id == None` type-set questions; the scheduling lane's own fail-closed rule
for allow-listed credentials is orthogonal and unchanged). **Handoff:** the
scheduling owner can replace `libredev:all` with `deployment:update` at
`workspaces/scheduling.rs:1171` (and optionally `read` → `deployment:read`
for the GET). When they do, the contract test tells them to delete the
matching entries from `DOCUMENTED_PRE_PROVISIONED` in
`authn/scope_contract.rs` — it fails once a pre-provisioned name becomes
actually enforced.

## Scope-contract tests (`authn/src/authn/scope_contract.rs`)

- `every_required_scope_literal_is_mintable_and_mapped` walks `src/**/*.rs`
  at source level and inventories every enforced bearer-scope name: direct
  `require_scope(...)` calls (free or method form, with literals,
  same-file/path-reexported consts), wrapper functions taking a `scope: &str`
  parameter (gated by enforcement markers in the body, so audit-label helpers
  like `oauth2` `record_grant_audit` are not false positives), and inline
  `scope == ".."` membership checks. Every inventoried name must be mintable
  (catalog or alias) **and** mapped; dynamic (non-literal) scope arguments
  are a small documented set (`provisioners/keys.rs::require_key_scope`).
- Reverse coverage: every advertised catalog name must be enforced somewhere
  or documented in `DOCUMENTED_PRE_PROVISIONED`
  (`deployment:read/update` — scheduling switch-over pending;
  `provisioner:daemon` — gRPC key plane, not an HTTP bearer literal). This
  is what keeps `scopes_supported` from drifting in either direction.
- Catalog hygiene: names canonical, unique, mapped; aliases absent from the
  catalog, canonicalizing into it, and mapped.
- Sanity list pins that the scanner sees all currently-enforced names
  (including `file:create` after this lane), so a broken scanner cannot
  silently pass. `SCOPE_CONTRACT_DEBUG=1` dumps the raw inventory.

Current inventory of enforced literals (all mintable + mapped): `read`,
`update`, `template:manage`, `file:create`, `workspace:{create,update,start,stop}`,
`connection:use`, `token:manage`, `audit_log:read`, `user:manage`,
`oauth2_app:manage`, `libredev:all`.

## Handler-owner handoffs

- **Scheduling lane:** switch quiet-hours PUT `libredev:all` →
  `deployment:update` (`workspaces/scheduling.rs:1171`); GET optionally
  `read` → `deployment:read`. Then remove those names from
  `DOCUMENTED_PRE_PROVISIONED` (the test enforces the removal).
- **Audit, firewall, sharing-policy, apps, devcontainers, builds, workspaces,
  terminal/portforward (`connection:use`), users/appearance:** no action —
  their literals (`audit_log:read`, `update`, `connection:use`, `read`, …)
  are now all mintable and mapped; the contract test protects them going
  forward.
- **Service-accounts lane:** programmatic principals that upload need
  `file:create` or `libredev:all` in their scope names (Finding A rule above).
- **OpenAPI-surface lane (blocker, not fixed by me — see Environment):**
  `crates/libredev-types/src/templates.rs` WIP contains two invalid utoipa
  attributes that break the whole workspace build.

## Environment / pre-existing tree breakage (NOT mine, NOT fixed in the main tree)

The main working tree currently does not compile, all of it from other
lanes' uncommitted WIP:

1. `crates/libredev-types/src/templates.rs` — `schema(value_type = String,
   enum("owner", ..))` (invalid utoipa 6 syntax, line ~160) and
   `schema(additional_properties = false)` on `CreateTemplateVersionRequest`
   (line ~341) produce 6 errors that block every crate downstream.
2. `templates/lifecycle.rs:187` reads `body.require_active_version`, which
   the same WIP file intentionally removed from `UpdateTemplateRequest` —
   production `libredev-server` cannot compile against it.
3. `terminal.rs` trait/`issue_ticket*` signatures gained a `token_scope`
   parameter but `terminal.rs` and `ports_stream.rs` test mocks/call sites
   were not updated (lib-test profile only).

Because this lane may not edit those files, all verification ran in a
disposable sandbox worktree `/home/will/git/libredev-scope-verify`
(`git worktree add --detach` + rsync of the dirty tree, sources only) where
exactly those three breakages were neutralized with throwaway edits
(never copied back). My lane's files in the main tree are byte-identical to
what passed the suites below. Remove the sandbox with
`git worktree remove /home/will/git/libredev-scope-verify` once the owners
fix their trees (then rerun this lane's suites in the main tree).

## Verification (sandbox tree = main tree + the neutralizations above)

With `CARGO_TARGET_DIR=/home/will/git/libredev/target`:

- `cargo test -p libredev-server --lib` — **780 passed, 0 failed** (includes
  3 scope-contract tests, 5 upload-gate tests, 2 authn mint/compat tests,
  4 store vocabulary tests, the untouched audit legacy-`403` test).
- `cargo test -p libredev-server --test authn_regression` — **14 passed**.
- `cargo test -p libredev-server --test oauth2_provider` (RFC 9728 metadata) — **35 passed**.
- `cargo test -p libredev-server --test pg_auth_store` (legacy `audit:read` token rows) — **19 passed**.
- `cargo test -p libredev-server --test templates_files` (real-PG upload lane) — **13 passed**.
- `cargo test -p libredev-server --test authorization` — **7 passed**;
  `--test workspace_authz_pg` (scheduling lane) — **13 passed**.
- `cargo clippy -p libredev-server --lib` — no warnings attributable to this
  lane's files (the two `authn/store.rs` warnings it initially flagged were
  fixed; remaining repo warnings, incl. the `into_api_error` closure style,
  are pre-existing patterns used identically by the surrounding code).
