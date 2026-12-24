# Provisioner-tag workflows lane

## Implemented behavior

### Server (template import and dry-run intake)

- `crates/libredev-server/src/templates/job_tags.rs` owns the tag intake: `normalize_submitted_tags` (rejects a submitted `scope` outside `organization`/`user` with a `provisioner_tags.scope` field error and a submitted `owner` that is neither empty nor the authenticated submitter with a `provisioner_tags.owner` field error), `normalize_inherited_tags` (re-pins the reserved `scope`/`owner` pair to the new submitter, keeping custom keys), `organization_job_tags` (the `scope=organization`, `owner=""` default), and `stamp_import_job_tags` (writes computed tags onto the just-created import job row inside the same transaction, skipping the write when they equal the durable store's default row).
- `POST /templates/{template_id}/versions` (`handlers.rs`): the strict `CreateVersionBody` gained `provisioner_tags`. Tag intake runs before example/file resolution so a refused document persists neither a version row nor an example-push file row. Omitted inherits the template's active-version import-job tags (re-pinned to the importer); an explicit map — including an empty one, the wire spelling of the organization default — overrides inheritance. The in-memory test assembly (no `conn()`) refuses submitted tags with 503 rather than dropping them.
- `POST /versions/{version_id}/dry-run` (`control.rs`): the strict `CreateDryRunBody` gained `provisioner_tags` with the same inherit-vs-override semantics against the target version's import job. The created job view echoes the server-pinned tags. The matched-provisioners diagnostic (`GET /versions/{version_id}/dry-run/{job_id}/matched-provisioners`, nested alias included) answers aggregate `count`/`available`/`most_recently_seen` against the job's persisted tags using the same `tagset_contains` containment as daemon acquisition.
- `libredev-types/src/templates.rs`: `CreateTemplateVersionRequest` and `CreateTemplateVersionDryRunRequest` carry `provisioner_tags: Option<BTreeMap<String, String>>` with `skip_serializing_if`, so the omitted/explicit-empty states stay distinct on the wire; `TemplateDryRunJob` exposes `tags`. Wire tests pin omitted vs `{}` vs populated bodies.

### Typed Rust client

- New `crates/libredev-client/src/template_tags.rs`: `ProvisionerTags::{Inherit, Override}` models the two wire states, `parse` accepts the CLI `--provisioner-tag k=v,k2=v` shape (split on the first `=`, trim, reserved keys passed through untouched for the server to adjudicate), and `create_template_version_tagged` / `create_template_dry_run_tagged` delegate to the existing `endpoints.rs` methods. Wiremock tests assert exact request bodies: inherit carries no `provisioner_tags` key, an explicit empty map serializes `{}`, an override replaces a stale field value, and the dry-run response decodes the pinned tags. Registered as `pub mod template_tags;` in `lib.rs`.

### Svelte console

- `site/src/lib/api/templates.ts`: `provisioner_tags` on `CreateTemplateVersionFields` and `CreateTemplateDryRunInput`, `tags` on `TemplateDryRunJob`, and `getTemplateDryRunMatchedProvisioners` for the aggregate diagnostic.
- New accessible `site/src/lib/components/provisioner-tags-editor.svelte`: inherit/custom radio group (inherit default), key/value rows with add/remove, an explicit "targets untagged organization daemons" status for the empty custom state, local problem reporting for duplicate keys, invalid reserved `scope`, and non-empty reserved `owner` (blocking form submission), plus loading (`aria-busy` + status), disabled, empty, and server-error states. It never rewrites values — the server stays the sole authority on the pinned pair.
- Wired into `templates/new` (publish body carries `undefined` vs the exact map; server `provisioner_tags.*` refusals route into the editor, other errors keep the generic banner) and into the version-page dry-run panel (same error routing; created-job view shows claim tags and a per-job matched-provisioners status line: loading/error/N can claim/waiting for a matching daemon).

### Tests

- `crates/libredev-server/src/templates/job_tags.rs`: unit tests for normalization, spoof refusal, inheritance re-pinning, and a `tagset_contains` test tying each persisted row shape to exactly the daemons the acquirer would pick.
- New `crates/libredev-server/tests/template_provisioner_tags_pg.rs` (pg-gated, skips without Postgres): omitted-field dry-run inheritance echoing the persisted row; explicit map/empty-map override persistence; spoof matrix (foreign owner with/without scope, invalid scope) answering 400 with the named field and creating no job; a consistent own-owner claim pinning user scope; import default with no active version, active-version inheritance with owner re-pinning, explicit override, and spoof refusal leaving no version/job/file rows; cross-organization isolation on both paths with same-org peer inheritance; and matched-provisioners counts following the overridden effective tags.
- `site/src/lib/api/templates.test.ts`: exact-body tests for omitted vs populated vs `{}` on both bodies, tag decoding on the job view, and matched-provisioners URL decoding. `site/src/lib/components/provisioner-tags-editor.test.ts`: SSR-render tests for the inherit default, custom empty state, busy/error/disabled states, and inherited-summary override.

## Files

- `crates/libredev-server/src/templates/job_tags.rs`
- `crates/libredev-server/src/templates/handlers.rs`
- `crates/libredev-server/src/templates/control.rs`
- `crates/libredev-types/src/templates.rs`
- `crates/libredev-client/src/template_tags.rs` (new)
- `crates/libredev-client/src/lib.rs` (one `pub mod` line)
- `crates/libredev-server/tests/template_provisioner_tags_pg.rs` (new)
- `site/src/lib/api/templates.ts`
- `site/src/lib/api/templates.test.ts`
- `site/src/lib/components/provisioner-tags-editor.svelte` (new)
- `site/src/lib/components/provisioner-tags-editor.test.ts` (new)
- `site/src/routes/(app)/templates/new/+page.svelte`
- `site/src/routes/(app)/templates/[name]/versions/[num]/+page.svelte`
- `reports/provisioner-tag-workflows.md`

`templates/store.rs` (owned by another lane) was not modified; it already inserts the organization-default tag row and exposes `conn()`/`create_import_version_tx`, which this lane's stamping relies on. No generated files, OpenAPI surface/authorization core, or CLI sources changed.

## Verification

**Tests were written but NOT executed** — this lane ran under a write-only mandate (no `cargo test`, `vitest`, or Playwright). Validation is still required:

- `cargo test -p libredev-server --lib templates::job_tags`
- `cargo test -p libredev-server --test template_provisioner_tags_pg` (needs Postgres; skips otherwise)
- `cargo test -p libredev-client template_tags`
- `cargo test -p libredev-types templates`
- `pnpm exec vitest run src/lib/api/templates.test.ts src/lib/components/provisioner-tags-editor.test.ts`
- `cargo clippy` / full `svelte-check` and builds for the touched crates/files

Static checks that did run:

- `rustfmt --edition 2024 --check` on every touched Rust file — passed.
- `prettier --check` on every touched site file — passed.
- `eslint` on every touched site file — passed.
- `svelte-check` — no errors or warnings in any touched file (46 pre-existing errors sit in other lanes' query test files).

## Outstanding handoffs

- CLI: `--provisioner-tag k=v` flag on template create/publish and dry-run commands. The client hook is ready — `libredev_client::template_tags::ProvisionerTags::parse` feeds `create_template_version_tagged` / `create_template_dry_run_tagged` directly; only `libredev-cli` argument plumbing remains (out of this lane's ownership).
- `templates/store.rs`: no change needed; if that lane changes the default job-tag row, `stamp_import_job_tags`'s skip-on-default comparison and the pg-test expectations (`ORG_DEFAULT`) must track it.
- OpenAPI/surface inventory for the new request fields and the matched-provisioners response is generated elsewhere and untouched here.
