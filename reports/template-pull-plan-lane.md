# Template pull/plan and dry-run diagnostics lane

## Scoped implementation

- `crates/libredev-server/src/templates/handlers.rs`: added `GET /api/v1/files/{file_id}`. It requires read scope, loads authorization metadata through the existing creator-aware `file_access` path, authorizes before `file_with_data`, and returns the original bytes and stored content type. Non-empty `format` conversion requests are rejected explicitly rather than returning the wrong representation.
- `crates/libredev-server/src/templates/control.rs`: added flat and nested dry-run `resources` and `matched-provisioners` routes. Both use the existing authorized dry-run workspace-read path and validate version/template/organization binding. Job views now include non-secret scheduler tags for CLI diagnostics.
- `crates/libredev-server/src/templates/resources.rs`: added dry-run terminal-payload loading and reused the import resource/agent/app projection. `CompletedTemplateDryRun` resources are projected as start resources with deterministic ids and the existing sensitive metadata/environment redaction. Pending jobs return 400; missing or cross-organization jobs remain hidden.
- Matched provisioners use the job's organization, provisioner kind, and persisted tags, `libredev_provisionerd::tags::tagset_contains`, and the standard 90-second freshness window. The response contains `count`, `available`, and `most_recently_seen`; it does not require daemon-inventory read permission beyond the already authorized dry-run read.
- `crates/xtask/src/surface.rs`: added handwritten route-manifest rows for the new routes. No generated `openapi.json` or TypeScript SDK files were edited or regenerated.

## CLI

- Added `crates/libredev-cli/src/template.rs` and wired it through `src/lib.rs` and `src/cli.rs`.
- `templates pull` supports `--version active` (default), `latest`, a version name, or a version id; `--tar` writes the original archive bytes; extraction supports raw tar and gzip with bounded input, regular files/directories only, traversal and link rejection, duplicate normalized-path detection, existing symlink/hardlink protection, and non-empty destination confirmation/`--yes`.
- `templates plan` publishes a new version of an existing template (selected by `--template` or the directory name), waits for import, and runs the same dry-run diagnostic/resource flow without activating the version or creating a workspace.
- `templates versions dry-run` now fetches matched-provisioner diagnostics, waits for completion (optionally following logs), reports failures, and renders the planned resources and agent apps.
- Added `chrono` and `flate2` to the CLI's existing workspace dependency set; no generated files were changed.

## Tests added/updated

- Server: exact raw-byte download, creator and template-update authorization, read-scope and malformed-id behavior, unsupported format rejection, dry-run matched tags/kind/organization/owner isolation, freshness/pending diagnostics, terminal resource projection/redaction, and flat/nested routes.
- CLI: active/latest/specified selection, raw `--tar` byte parity, traversal and symlink safety, dry-run diagnostics/resources, and plan flow without activation.

## Verification and coordination

- `cargo check -p libredev-server --lib` passed before later concurrent edits introduced unrelated errors.
- `rustfmt --edition 2024` was run on the new CLI module and its new integration test. `git diff --check` on the scoped files was clean.
- The new CLI module was also compiled and its unit tests run in an isolated temporary harness with the same interfaces stubbed: 3/3 passed (archive traversal/links/duplicate paths, existing symlink refusal, and latest-version selection). The `template_flow.rs` and `job_control.rs` integration tests also type-checked in that harness. This caught and fixed the `dyn Write` import and an `unused_mut` warning without changing repository dependencies beyond the two declared CLI dependencies.
- Focused server/CLI test builds are currently blocked by unrelated concurrent errors in `github_auth` (and earlier `oidc`/workspace/type edits). Those files were not changed by this lane. Re-run:
  - `cargo test -p libredev-server --test templates_files raw_file_download_is_exact_and_creator_or_template_update_authorized`
  - `cargo test -p libredev-server --test templates_control_pg dry_run_diagnostics_match_tags_and_project_terminal_resources`
  - `cargo test -p libredev-cli --test template_flow`
  - `cargo test -p libredev-cli --test job_control`
- Shared `src/lib.rs`, `src/cli.rs`, `Cargo.toml`, and `surface.rs` received only targeted edits; concurrent workspace/sharing/state and other lane changes were preserved. The creator-dedup migration and generated outputs were not touched.

## Follow-up addendum: CLI job-control fixture (2026-12-23)

### Root cause

The focused `template_version_logs_cancel_and_dry_run_are_live` failure was a stale
wiremock fixture, not a server authorization or tag-containment regression. The
fixture's high-priority `running` status mock used `expect(1)` without
`up_to_n_times(1)`. Wiremock expectations count calls but do not limit responses,
so that mock continued returning `running` until the CLI's 300-second timeout.
The dry-run creation responses also omitted the tags that the server actually
returns: `normalize_dry_run_tags` converts an untagged import to
`{"scope":"organization","owner":""}`. The CLI therefore printed a misleading
`tags {}` diagnostic.

The initial `count: 0` matched snapshot was retained deliberately as a no-registered-daemon-yet
scenario, with the terminal status mock representing a daemon becoming available later.
It was not replaced with a fabricated positive match. The server's existing
`tagset_contains` behavior and authorization paths were left unchanged.

### Exact changes

Only `crates/libredev-cli/tests/job_control.rs` and this report were changed:

- Added the normalized organization tag set to both dry-run creation responses.
- Added `.up_to_n_times(1)` to each temporary `running` status mock so the
  terminal `succeeded` mock can answer subsequent polls.
- Added assertions that the pending warning is rendered, contains the normalized
  organization tag, and does not contain the stale `tags {}` representation.
- Preserved all existing log, cancellation, resource, follow, and dry-run
  assertions and coverage.

### Verification

- Focused reproduction before the fix: 1 failed after 300.10s with the timeout
  and `tags {}` warning.
- Focused test after the fix: 1/1 passed in 1.04s.
- `cargo test -p libredev-cli --test job_control`: 3/3 passed.
- `cargo test -p libredev-server --test job_control_pg`: 4/4 passed.
- `cargo test -p libredev-server --test templates_control_pg`: 6/6 passed.
- `cargo test -p libredev-cli --test template_flow`: 4/4 passed, including raw
  planning, raw tar parity, traversal rejection, and version selection.
- `rustfmt --edition 2024` was run on `crates/libredev-cli/tests/job_control.rs`;
  scoped diff checks are clean.

No requested focused target remains blocked. The full workspace was not rerun;
unrelated concurrent WIP can still affect that broader command.
