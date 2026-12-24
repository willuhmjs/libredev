# Autostart parameter-mismatch preflight — lane report

Scope: give the workspace owner an honest, server-predicted warning *before*
the scheduler repeatedly fails an `automatic_updates=always` autostart on the
enqueue-time parameter enforcement. One LibreDev-owned read endpoint (exact
version-selection + parameter-carriage mirror of the enqueue), a typed client
module, a site warning on the workspace page, and tests. No builds were run
in this lane — see "Validation still required".

## The behavior being surfaced

`automatic_updates=always` (stored as `update_policy = 'automatic'`) starts
ride the template's *ready* active version and, per the enforcement's
continuity rule (`builds/enqueue.rs:205-252`), carry the previous build's
durable parameter values **only when the target version equals the version
that produced them** — a version change re-collects parameters. An autostart
submits no values itself. So a new active version that adds a required
parameter makes every scheduled start fail `VALIDATION_FAILED` at enqueue,
and nothing tells the owner until they notice. The preflight evaluates
exactly that situation before any build is attempted.

## Files owned by this lane

- `crates/libredev-server/src/workspaces/autostart_preflight.rs` — handler +
  pure logic (new). `GET /workspaces/{workspaceId}/autostart-preflight`.
- `crates/libredev-server/src/workspaces/mod.rs` — `pub mod
  autostart_preflight;` and the one-line route merge into `routes()` (touch).
- `crates/libredev-server/src/templates/parameters.rs` —
  `preflight_build_parameters_pool`: a read-only, pool-executing twin of
  `enforce_build_parameters_tx` reusing the same `evaluated_schemas_for_version`
  → `parse_specs` → `evaluate` chain and returning only the error-severity
  diagnostics the enforcement would refuse with (integration, not a rewrite;
  the enqueue path is untouched).
- `crates/libredev-client/src/autostart.rs` — typed `Client::autostart_preflight`
  with wiremock tests (new); `lib.rs` module registration (touch).
- `crates/libredev-types/src/workspaces.rs` — `AutostartPreflight` +
  `AutostartPreflightDiagnostic` DTOs with a serde round-trip/defaulting test
  (touch, additive).
- `crates/libredev-server/tests/autostart_preflight_pg.rs` — real-Postgres
  integration tests (new).
- `site/src/lib/api/workspaces.ts` — `AutostartPreflight` interface +
  `getAutostartPreflight` (touch, additive).
- `site/src/lib/api/queries/workspaces.ts` — `workspaceKeys.autostartPreflight`
  + `autostartPreflightQueryOptions` (touch, additive).
- `site/src/routes/(app)/@[owner]/[workspace]/+page.svelte` — the warning UI
  (touch).
- `site/src/lib/api/workspaces.test.ts`, `site/src/routes/(app)/@[owner]/[workspace]/route.test.ts` —
  wire-shape and page-wiring tests (touch, additive).

## Semantics (enforcement parity)

The preflight mirrors the enqueue exactly, using the same code paths:

- **Version**: `ready_upgrade_target` (ready-import gate) +
  `choose_version_source(Start, None, pinned, ready, template.active_version_id,
  update_policy, lock_updates)` — no caller pin, the scheduler's selection.
  A refusal becomes `blocked_reason` (the server's verbatim message) with
  `target_version_id: null`, never a guessed version.
- **Carriage**: request map is empty (an autostart submits nothing); previous
  map = the latest build's durable values, opened with the same
  `open_value`/keyring fail-closed path, and only when the target version
  equals the pin (the upgrade case carries nothing).
- **Mismatch** = the evaluator's error diagnostics; `missing_parameters` is
  the sorted `required`-code subset. Warnings are not surfaced (only what can
  fail the autostart).

Honesty rules: the prediction is defined only for the implemented `always`
path — every other policy answers `applicable: false` with empty evaluation
fields (no `require_active_version`-style mode is invented); the read mutates
nothing; and no parameter value crosses the wire — diagnostics carry field
names and refusal messages only. A deployment without the envelope keyring
propagates the same fail-closed error an autostart would hit.

## Access control

Exactly the credential `GET /workspaces/{id}` needs: `AuthContext::require_scope
("read")`, then `require_workspace_action(Read)` (workspace RBAC floor, ACLs,
and the PAT resource ceiling via `resolve_workspace_actor`). Cross-org and
ceiling-excluded callers get 404, never an existence-disclosing 403. The pg
test pins all three gates (peer 404, mutation-only PAT 403, `read` PAT 200,
resource-pinned PAT sees only its workspace).

## Site behavior

The page issues the preflight query only for `automatic_updates === 'always'`
workspaces (the only evaluated path; no polling — build/policy writes
invalidate through the `workspaces` key tree). When `applicable &&
parameter_mismatch`, the behind-the-template status banner is replaced by a
`role="alert"` warning explaining that scheduled starts keep failing with the
same validation error until a manual update re-collects the values, naming the
missing parameters, and offering the existing `updateAndStart()` action through
the same `canUpdateNow`/`updateAuthorized` gates (with the honest reason when
the action cannot run). An unresolvable target surfaces the server's
`blocked_reason` verbatim.

## OpenAPI surface handoff (surface owner)

The route is registered and the typed DTO exists, but per lane boundaries this
lane did **not** touch `openapi.json`, the inventory test, or `xtask`. The
inventory scan classifies `workspaces/mod.rs routes` as
`Mount::Api("/api/v1")`, so until the surface lands, `openapi_inventory`
(`every_mounted_route_is_in_snapshot`) will report the expected drift for
exactly one operation. Handoff rows:

1. `crates/xtask/src/surface.rs` — register the schemas `AutostartPreflight`
   and `AutostartPreflightDiagnostic` and add beside the `favorite` ops:
   ```rust
   Op {
       method: "get",
       path: "/workspaces/{workspaceId}/autostart-preflight",
       summary: "Predict the next autostart's version and parameter outcome",
       public: false,
       req: Req::None,
       ok: Success::json("200", "AutostartPreflight"),
       query: &[],
   },
   ```
2. Regenerate the snapshot: `cargo run -p xtask -- openapi --write`, then
   `cargo run -p xtask -- openapi --check`.
3. `site/src/lib/api/schema.d.ts` / `types.gen.ts` refresh follows the
   regenerated snapshot (generated files stay untouched by this lane).

## Tests written (per requirement: written, not executed)

- Server unit (`autostart_preflight.rs::tests`): clean answer; sorted
  `required`-subset `missing_parameters` with evaluator-order diagnostics;
  non-`always`/`Unknown` policies never claim evaluation.
- Types unit: DTO round-trip + unevaluated payload defaulting.
- Client unit (`autostart.rs::tests`, wiremock): route path, mismatch decode,
  non-always defaults, `blocked_reason` decode.
- Server pg (`autostart_preflight_pg.rs`, self-skipping fixture): matching
  carried set is clean; newly-required parameter on the upgrade target is
  predicted and the guided manual update flips it back (and values never
  reach the wire); unready active version keeps the pin; absent latest build
  targets the active version or names the block; `manual` policy stays
  unevaluated and `lock_updates` keeps the pin; the three authorization gates
  plus cross-org 404.
- Site: wire-shape tests for `getAutostartPreflight` (exact route, list
  defaulting, blocked payload) and page-wiring source tests for the alert,
  guidance copy, action gating reuse, and blocked-reason branch.

## Validation still required (nothing was executed in this lane)

- `cargo test -p libredev-types`
- `cargo test -p libredev-client`
- `cargo test -p libredev-server --lib` (covers `workspaces::autostart_preflight`)
- `cargo test -p libredev-server --test autostart_preflight_pg`
- `cargo test -p libredev-server --test openapi_inventory` — expect the single
  documented drift until the surface handoff above lands.
- `pnpm -C site test && pnpm -C site check`
