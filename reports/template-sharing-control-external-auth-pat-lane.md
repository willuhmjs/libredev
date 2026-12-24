# Template sharing/control/external-auth PAT resource-scope lane

## Root causes and implementation

The template sharing, control, and template-version external-auth handlers resolved
owner/role or organization visibility without consistently intersecting the
authenticated credential's resource allow-list. In particular, an owner floor or
a deployment-owner grant could otherwise bypass a restricted PAT, and the dry-run
workspace resource had no concrete id, making its scope check a type-set question.

### `templates/sharing.rs`

`resolve_with_owner_floor` now attaches `AuthContext::authorization_scope()` after
role resolution and before returning the actor. ACL reads, ACL mutations, the
escalation guard, and the `can_manage` projection all evaluate through that scoped
actor. Creator-owner floors, explicit-deny precedence, share-cap/ACL vocabulary,
and existence-hiding 403/404 behavior are unchanged.

### `templates/control.rs`

The shared resolver attaches the credential scope before template or workspace
owner-floor/RBAC evaluation. This covers import logs, import cancellation, dry-run
creation, dry-run get/log/resources/matched-provisioners, and dry-run cancellation.
The separate import-resources template-scope check remains in place.

The concrete resource model is intentional:

- Template ACL, import log/cancel, import resources, and external-auth status use
  the `template` resource with the concrete `templates.id`, organization, owner,
  and (where applicable) ACL facts.
- Dry-run creation retains workspace RBAC but uses the concrete parent
  `template_versions.id`; no job row exists until the request commits.
- Existing dry-run get/log/resources/matched-provisioners/cancel retain workspace
  RBAC but use the concrete `provisioner_jobs.id`, with the job initiator as owner
  and the template organization.

The import-resources route retains its historical **403** response when an
otherwise readable template is excluded by the PAT allow-list. Other control reads
retain existence-hiding **404** behavior; readable resources with insufficient
mutation permission retain **403**. The route-specific scope-denial translation is
applied only to import resources, not by weakening the scoped evaluator.

### `external_auth/handlers.rs`

Template-version status still requires the coarse `read` scope. Authorization now
loads the template and organization together, requires the credential's `read`
permission on the concrete template id, and then preserves the existing site-owner
or organization-membership visibility rule. A restricted site owner cannot bypass
the allow-list, and a non-member remains hidden. The service-side OAuth resolver
and agent/claim credential-delivery code were not changed.

## Focused tests

- `tests/sharing_pg.rs::template_permissions_enforce_pat_resource_scope` uses two
  templates and covers ACL GET/PUT/DELETE, creator and non-creator owner/role paths,
  valid A access, hidden B access, and service-account empty/valid scopes.
- `tests/templates_control_pg.rs::pat_resource_scope_covers_import_logs_and_cancel`
  uses two templates/versions and covers import logs and cancellation for owner,
  peer, and service-account credentials.
- `tests/templates_control_pg.rs::pat_resource_scope_covers_dry_run_control_and_diagnostics`
  uses two versions and concrete dry-run jobs and covers create, get, logs,
  resources, matched-provisioners, and cancellation, plus empty/valid machine
  scopes.
- `src/external_auth/tests.rs::pg_template_status_enforces_pat_resource_and_organization_scope`
  uses two templates/versions and covers creator, organization peer, site owner,
  outsider, and service-account status authorization. It also verifies that the
  service-side credential resolver still returns the owner's OAuth credential.

## Verification (2026-12-23)

Final focused runs all passed:

- `cargo test -p libredev-server --test sharing_pg template_permissions_enforce_pat_resource_scope -- --exact` — **1 passed**.
- `cargo test -p libredev-server --test templates_control_pg pat_resource_scope_covers -- --nocapture` — **2 passed**.
- `cargo test -p libredev-server --lib external_auth::tests::pg_template_status_enforces_pat_resource_and_organization_scope -- --exact --nocapture` — **1 passed**.
- `cargo test -p libredev-server --test sharing_pg --test templates_control_pg --test templates_version_resources_pg` — **23 passed, 0 failed** (sharing 13, control 8, version resources 2).
- `cargo test -p libredev-server --lib external_auth::tests` — **11 passed, 0 failed**, including `pg_claim_resolution_uses_workspace_owner_and_job_binding` and prebuild credential-delivery coverage.
- `cargo test -p libredev-server --test templates_lifecycle_pg` — **14 passed, 0 failed**, including restricted-PAT and service-account scope cases.
- `cargo test -p libredev-server --test workspace_authz_pg` — **13 passed, 0 failed**, including workspace/build PAT resource allow-list cases.
- `rustfmt --edition 2024 --check` on all six owned Rust files — passed.
- Trailing-whitespace check on the owned Rust files and this report — passed.

The builds retain the repository's existing warnings; there were no test failures.
