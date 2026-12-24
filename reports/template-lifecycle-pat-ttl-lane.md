# Server template PAT and default-TTL lane

## Scope and root causes

### P1: PAT resource allowlists

`templates/lifecycle.rs::authorize_template` resolved roles and added the
creator-owner floor but did not attach `auth.authorization_scope()` to the
resolved actor. Template detail/list also used membership-only visibility, so a
restricted PAT could read or mutate a template outside its resource allowlist.

The lifecycle evaluator now attaches the scope before both the requested action
and its read fallback. Template detail/list apply the same scope intersection
to the existing membership/site-owner visibility rule. Creator floors, explicit
denies, owner behavior, and 403/404 existence hiding are unchanged.

### P2: default TTL

The shared `UpdateTemplateRequest` already exposed `default_ttl_ms`, but the
local lifecycle rejected it and the local create/patch/store models omitted it.
The database column and start-build inheritance already existed. The local
create body, `NewTemplate`, `TemplatePatch`, SQL/in-memory stores, response
model, and audit snapshots now carry an optional `default_ttl_ms` with these
semantics:

- Create omitted: use the baseline schema default `604800000` ms.
- Create explicit nonnegative value: persist it.
- Patch omitted: preserve the stored value with `COALESCE`.
- Patch explicit zero: disable autostop.
- Negative create/patch values: HTTP 400 validation, with no domain write or
  audit event.
- Create and update audit diffs include `default_ttl_ms` through a lifecycle-
  local helper; the shared audit registry was not changed.

The lifecycle test fixture also initially omitted `template_versions.source_file_id`.
`builds/enqueue.rs` requires that link when copying the source archive, so its
workspace creation returned 404 before inheritance could be tested. The fixture
now seeds a real `files` row and `source_file_id` for every version. No production
workspace or enqueue code was changed for this issue.

## Files changed

- `crates/libredev-server/src/templates/lifecycle.rs`
- `crates/libredev-server/src/templates/handlers.rs`
- `crates/libredev-server/src/templates/store.rs`
- `crates/libredev-server/tests/templates_lifecycle_pg.rs`
- This report.

No `workspaces/mod.rs`, `builds/mod.rs`, or `builds/enqueue.rs` changes were
needed. No SDK client/types, generated files, migrations, OpenAPI surface, or
inventory files were edited.

## Schema handoff for the surface owner

- `POST /templates` accepts optional `default_ttl_ms` alongside the existing
  `organization_name` and `provisioner` inputs. Existing field names are
  unchanged.
- `PATCH /templates/{template_id}` accepts the already registered
  `UpdateTemplateRequest.default_ttl_ms: Option<i64>`. Omitted fields remain
  unchanged; zero is a valid explicit disable.
- Template responses now include `default_ttl_ms: i64` in addition to the
  existing `deprecated_reason`, UUID-string `created_by`, and nullable
  `active_version_id` shapes. No existing field was renamed or retyped.
- Audit snapshots and lifecycle diffs include `default_ttl_ms`; create and update
  transactions retain their existing atomic audit behavior.
- Start builds inherit the changed template default through the existing
  `builds/enqueue.rs` `COALESCE(w.auto_stop_ttl_ms, t.default_ttl_ms)` path.
  No inheritance defect was found in production code.
- There are no new routes. The surface owner should verify the inline create
  request row and response references against these shapes. The registered
  `UpdateTemplateRequest` already contains the TTL field. This lane did not
  edit the OpenAPI surface/inventory or generated output.

## Verification

- Focused TTL/build-inheritance test: **1/1 passed**.
- Full `templates_lifecycle_pg`: **13/13 passed**, including restricted-PAT
  detail/list/update/delete, valid allowlisted access, and service-account
  empty-scope/valid-scope regressions.
- `templates_files`: **13/13 passed**.
- `templates_control_pg`: **6/6 passed**.
- Template library tests (`cargo test -p libredev-server --lib templates::`):
  **77/77 passed**.
- Related workspace tests:
  - `workspace_create_applies_default_schedule_and_explicit_overrides`: **1/1**.
  - `running_deadline_can_be_extended_and_disabled`: **1/1**.
  - `follow_up_builds_inherit_effective_inputs_and_explicit_overrides_win`: **1/1**.
- `cargo check -p libredev-server --lib`: passed.
- `rustfmt` on edited files and scoped `git diff --check`: clean.

No requested focused target remains blocked. The full workspace was not rerun;
unrelated concurrent WIP may still affect that broader command.
