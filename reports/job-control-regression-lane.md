# Job-control regression investigation (2026-12-23)

## Root causes

- `dry_run_uses_template_primitive_without_creating_a_workspace` was a stale
  fixture, not a new dry-run RBAC regression. The current template-control
  contract (`templates/control.rs` and `templates_control_pg.rs`) allows a
  same-organization member with the workspace-create scope to create their own
  dry run; cross-organization callers remain existence-hiding 404s. The older
  job-control fixture expected the peer to receive 404, contradicting that
  contract. No implementation change was made to `templates/control.rs`.
- `sse_resume_uses_after_and_last_event_id` had a false-positive assertion.
  The resumed SSE body correctly contained only `two` and `three` (IDs 2 and
  3) plus the terminal frame. Every log JSON object contains
  `"source":"provisioner"`, and `provisioner` contains the substring `one`, so
  `!body.contains("one")` failed even though no `one` log was returned.

## Exact changes

Only `crates/libredev-server/tests/job_control_pg.rs` was changed:

- The dry-run test now explicitly checks cross-organization 404, then checks
  that the same-organization peer receives 201 with a pending job. It retains
  the later assertion that the peer cannot read the owner's job (404), and all
  existing job/payload/workspace/cancellation assertions remain intact.
- SSE assertions now check exact JSON output fields (`"output":"one"`,
  `"output":"two"`, and `"output":"three"`) instead of arbitrary substrings,
  and include the body in failure messages. This preserves and strengthens the
  cursor assertions rather than weakening them.

Coordination note for the template owner: the dry-run contract above is the
one already covered by `templates_control_pg`; please preserve it unless the
template-control lane intentionally changes that contract. No template-control
implementation or active template-owner files were edited here.

## Verification

With a temporary migration directory that omits the unrelated conflicting HA
migration (`LIBREDEV_MIGRATIONS_DIR=/tmp/opencode/job-control-migrations-nemochonk`):

- `cargo test -p libredev-server --test job_control_pg` — 4/4 passed.
- `cargo test -p libredev-server --test templates_control_pg` — 5/5 passed.
- `cargo test -p libredev-server --test templates_lifecycle_pg --test templates_version_resources_pg` — 10/10 and 2/2 passed.
- `cargo test -p libredev-server --test workspaces_pg build_logs_stream_over_sse -- --exact` — 1/1 passed.
- `git diff --check -- crates/libredev-server/tests/job_control_pg.rs` — clean.

The normal migration path is still blocked by unrelated concurrent schema
work: `0004_schema_inventory_reconcile.sql` creates `mesh_peers` as an
`UNLOGGED TABLE` at line 165, while the new `0039_ha_control_plane.sql` creates
it again at line 129. A normal `cargo test -p libredev-server --test
job_control_pg` therefore fails during migration with SQLSTATE 42P07 (`relation
"mesh_peers" already exists`) before any test executes. The earlier `boot.rs`
`Arc<PgPeerStore>` compile error was resolved by the other lane; the relevant
test targets compile successfully. No migration, OIDC, user, generated, or
formatting files were edited by this investigation.

A broader `cargo check -p libredev-server --all-targets` is not clean because of
unrelated concurrent WIP, not these changes: `tests/ha_failover_pg.rs` has
placeholder/invalid `futures` expressions and SQLx API errors;
`tests/security_properties.rs` has a token-array length mismatch;
`src/connectionlog/api.rs` unit tests use nonexistent `Uuid::now_v4`;
`src/scim/auth.rs`, `src/scim/filter.rs`, and `src/scim/model.rs` have their own
compile errors. The job-control and template-control test targets themselves
compile and run as listed above.
