# Dynamic parameter evaluation lane — shared-file touches

Dynamic (conditional) template parameter evaluation and build-time parameter
validation. The evaluator computes effective values, visibility, conditional
defaults/options, and owner-dependent interpolation from the cached import
plan (`template_version_parameters` rows, falling back to the import job's
terminal payload) plus the version's retained source HCL (`styling` extension
carries `x-libredev` conditional keys). One-shot and WebSocket evaluation
routes expose it to creation forms; the same evaluator gates build enqueue
(provisioning refusal with per-field `validations`), and `create_version`
statically validates declared `libredev_parameter` blocks before the import
job exists.

Behavioral reference: Coder `coderd/parameters.go` +
`coderd/dynamicparameters/resolver.go` (implemented independently; the static
JSON-schema checks alone are deliberately not the whole story — conditional
evaluation is the default path).

## Files owned by this lane (new)

- `crates/libredev-server/src/templates/parameters.rs` — evaluator, schema
  projection/`styling` merge, HCL declaration validation, evaluation routes
  (one-shot POST + guarded WebSocket), enqueue-time enforcement helpers.
- `crates/libredev-server/tests/parameters_evaluation_pg.rs` — route,
  WebSocket, and provisioning-refusal integration tests.
- `site/src/lib/api/parameters.ts` (extended) — evaluation client + types.
- `site/src/lib/parameter-evaluation.ts` (+ `.test.ts`) — pure reactive
  merge/error-mapping logic + debounce gate + WebSocket protocol reducer.
- `site/src/lib/api/parameters.test.ts` — evaluation client tests.

## Shared files touched (coordinate before editing)

- `crates/libredev-server/src/templates/mod.rs` — `pub(crate) mod parameters;`
  (plus re-export of `evaluate` request/response types if needed).
- `crates/libredev-server/src/templates/handlers.rs` —
  merge `parameters::routes()` into `templates_routes()`; call
  `parameters::validate_declaration` in `create_version` after
  `validate_archive` (static HCL parameter validation before import); widen
  `visible_template` to `pub(crate)` (same widening pattern the builder lane
  used for three helpers); `get_version_parameters` now falls back to the
  evaluator loader (terminal payload projection) when the rows table is empty
  for an older version.
- `crates/libredev-server/src/builds/enqueue.rs` — after
  `resolve_build_inputs`, call `parameters::enforce_build_parameters_tx`
  (Start transitions; refuses with 400 + per-field validations).
- `site/src/routes/(app)/workspaces/new/+page.svelte` and
  `site/src/routes/(app)/templates/[name]/new-workspace/+page.svelte` —
  debounced re-evaluation as inputs change (WebSocket, one-shot fallback);
  hide/enable prompts from the evaluated result; per-field errors.
- `site/src/lib/components/workspace-creation-parameters.svelte` — accepts
  `errors` and `evaluating` props; renders inline field errors.

## Not touched

- No proto changes (the conditional/owner extensions ride the stored JSON
  Schema `x-libredev` document and the `styling` HCL attribute; the cached
  `RichParameter` payload stays the projection source).
- `openapi.json` / `types.gen.ts` (generated) untouched.
- No provisionerd store changes: schema rows are read with a terminal-payload
  fallback instead of adding an import-time writer, so existing versions and
  other lanes' fixtures behave identically.
- Completed parameter continuity/mutability work (`builds/parameters.rs`
  resolution rules) unchanged; enforcement consumes its resolved outputs.

## Conditional extension contract (server + site mirror)

Stored schema documents keep accepting `x-libredev` flags; this lane adds:

- `x-libredev.visible_when` (parameter) / `x-libredev.options[].visible_when`
  (option): condition object; hidden parameters vanish from prompts and
  refuse enqueues that submit a value; hidden option values are refused.
- `x-libredev.defaults_when`: `[{ "when": <cond>, "value": <string> }]`,
  first match wins, static `default` is the final fallback.
- Condition objects: `{ "parameter": N, op… }` with `equals`, `not_equals`,
  `one_of`, `present`, `greater_than`, `greater_or_equal`, `less_than`,
  `less_or_equal`, `matches`; combinators `all`, `any`, `not`. Missing
  references compare false (use `present: false` / `not` to invert).
- Interpolation (defaults, option fields, title/description, condition
  operands): `${owner.id|username|email|full_name}` and
  `${parameter.<name>}`; `$${` is the literal escape.
- Authors declare these in HCL via `styling = jsonencode({ … })` on the
  `libredev_parameter` data source; the lane merges `styling` into
  `x-libredev` at read/enqueue time (the proto payload cannot carry them).

## Verification

- `cargo test -p libredev-server --lib templates::parameters` — 21/21 pass
  (interpolation `$${` escape, single self-cycle diagnostic,
  `parameters.<name>` declaration-error field prefixes, and duplicate-path
  validation dedup were fixed after the suite first ran).
- `cargo test -p libredev-server --test parameters_evaluation_pg` — 3/3 pass
  (one-shot evaluate: visibility/owner interpolation/diagnostics/unknown-name
  400/terminal-payload fallback/HCL `styling` gate; socket: request-id
  pairing, malformed-frame survival, validation failure frames, 401
  unauthenticated refusal; enqueue: hidden/invalid values refused with
  per-field `validations`, valid overrides accepted).
- `cargo check -p libredev-server --all-targets` — 0 errors.
- HCL `styling = jsonencode({ … })` literals are now unwrapped statically
  (`hcl_literal_expr`); dynamic expressions still contribute nothing.
- Duplicate normalized `.tf` paths (`main.tf` + `./main.tf`) no longer
  duplicate `parameters.<path>` validations: `validate_declaration`
  deduplicates identical `(field, detail)` pairs while keeping distinct
  complaints; regression test
  `duplicate_normalized_paths_validate_each_invalid_path_once`.
- OpenAPI surface: `templates/parameters.rs::routes` classified
  `Mount::Api("/api/v1")` in the inventory MANIFEST; three rows added to the
  xtask table — `GET …/versions/{version_id}/parameters` (200 array, auth),
  `POST …/parameters/evaluate` (body `{parameters?, previous?}` → 200
  `{parameters, diagnostics}`, auth), `GET …/parameters/evaluate-ws`
  (101 websocket, auth). `cargo run -p xtask -- openapi --check`: current
  (175 paths, 230 operations, 95 schemas) with the central regeneration.
- `cargo test -p libredev-server --test openapi_inventory` — 3/4 pass;
  `every_mounted_route_is_in_snapshot` fails only on 25 other-lane routes
  (insights, tokens, roles, quiet-hours, schedules, `builds/{buildId}/
  parameters`) missing their surface rows; no template-parameter route is
  missing in either direction.
