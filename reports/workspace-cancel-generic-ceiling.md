# Generic provisioner-job cancel — parent-workspace update ceiling (gate 68)

Closes gate-63 recorded deviation 2 (`reports/workspace-cancel-policy-store-enforcement.md`,
"Remaining deviations" item 2), ruled NOT ACCEPTED by main with this gate
dispatched (coordination log in `reports/openapi-surface-integration.md`):
`POST|PATCH /provisioner-jobs/{job}/cancel` on a `workspace_build` job now
requires BOTH the existing `provisioner_job` update ceiling AND the
authoritative **parent-workspace update** decision before the template policy
and before any mutation — matching Coder, whose dbauthz `CancelProvisionerJob`
requires `update workspace` on the build's parent inside the same call.
Implemented write-only (no build/test execution in this lane); all changes are
uncommitted and unverified — see Required validation.

## Enforcement point and exact order

Single enforcement point: `provisioners::jobs::cancel`
(`crates/libredev-server/src/provisioners/jobs.rs`). The handler now takes the
authenticated `AuthContext` extractor directly (which is exactly what the
previous `Authorizer` extractor consumed internally: `AuthService` +
`require_session`) and builds the `Authorizer` via
`Authorizer::from_context(&state, &auth)` — byte-identical construction —
because the workspace funnel needs the credential (scope + allow-list), not
just its resolved grants (`Authorizer` stores the resolved grants and hides
the credential). Gate order inside the handler:

1. `fetch_job` — unknown id `404` (existence floor, unchanged).
2. `provisioner_job` `Action::Read`/`Action::Update` RBAC via `job_decision`
   — `404` hides / `403` refuses split unchanged; PAT scope and `resource:`
   allow-list already intersected by the `Authorizer`.
3. `cancel_job_guard` — terminal / already-canceling `409`, before any policy
   or workspace read (unchanged; pinned by the new tests: an actor missing
   the new ceiling still gets `409` on a terminal job, never a workspace
   disclosure).
4. **New** (kind `workspace_build` only):
   a. `cancel_policy::resolve_build_workspace(db, job_id)` — the parent
      workspace (`id`, `owner_id`, `template_id`, `organization_id`,
      `user_acl`, `group_acl`) resolved through `workspace_builds JOIN
      workspaces` keyed by the path-pinned job id; never from caller input.
      Unresolvable ⇒ fail-closed `503` with the existing message wording,
      canceling nothing (see Accepted behavior changes).
   b. `require_parent_workspace_update(db, &auth, &workspace)` — the ceiling
      proper (credential-scope contract below). Denial ⇒ the route's generic
      `403` envelope `"You do not have permission to perform this action."`.
   c. `cancel_policy::enforce_provisioner_job_cancel_policy(...)` — the shared
      template flag policy, unchanged truth table, with the explicit pending
      exception inside it (flag exemption only).
5. `cancel_provisioner_job` — the only mutation, reached only after all of
   the above. Nothing after it changed (re-fetch, standalone audit write,
   response shape).

Non-`workspace_build` kinds (`template_version_import`,
`template_version_dry_run`) return before step 4 entirely — no parent
resolution, no workspace ceiling, no policy read — byte-identical to the
pre-gate behavior on this route and on their dedicated `templates/control.rs`
cancel routes (untouched). Trusted internal planes are untouched by
construction: the daemon `PgStore::cancel_job` cooperative path, the reaper,
and the prebuilds pool-retirement direct `canceled_at` stamp never route
through this handler (pinned by
`generic_store_level_cancellation_is_outside_the_route_gate`).

## Credential-scope decision (exact contract, vs LibreDev contracts and Coder)

The parent-workspace ceiling is the **same funnel the build surface uses**
(`builds::cancel_build` → `workspaces::require_workspace_action`), evaluated
against the resolved parent row, in two parts:

1. **Credential literal**: `auth.require_scope("workspace:update")` — the same
   literal gate `workspace_update_allowed` applies on the read projection,
   satisfied only by `workspace:update` or `libredev:all` (sessions mint
   `libredev:all`, so sessions pass; a `provisioner:daemon`-scoped token does
   not). Denial message: `"Token scope does not permit this operation."`
   (`403`, `require_scope`'s existing envelope).
2. **Engine decision**: `workspaces::resolve_workspace_actor` +
   `evaluate(Action::Update, Resource::new(WORKSPACE).with_id(parent).
   with_owner(parent.owner_id).in_org(parent.organization_id).with_acl(
   Acl::from_columns(user_acl, group_acl)))` — i.e. role grants ∩ the
   credential's derived scope (`scope_pair`: `workspace:update` ⇒
   (workspace, update); `provisioner:daemon` ⇒ (provisioner_job, `*`) only) ∩
   the PAT `resource:` allow-list ∩ the built-in workspace-owner floor grant.
   Bare `Authorizer::decision` was deliberately not used: it lacks the
   owner-floor push, which would deny workspace owners who pass the build
   route and would change gate-63's owner-with-role matrix.

Consequences (all pinned by tests): a generic provisioner token cannot bypass
the workspace decision (`provisioner:daemon` maps no workspace scope ⇒ refused
by part 1, and it outranks the flag — refused even under flag `true`); a
`workspace:update` PAT whose allow-list does not pin the parent workspace is
refused by the intersection; the owner floor makes the ceiling no stricter
than the build route's for the same actor; a restricted owner-role PAT is
refused even though the role overrides the flag — ceilings are conjunctive,
the flag policy never rescues a credential the ceilings refuse.

Denial shape: `403` generic envelope, **never `404`** — the job's existence
was already confirmed by the passed `provisioner_job` ceiling, so the parent
check refuses and never re-hides; existence hiding stays entirely at the
`provisioner_job` decision. The message deliberately does NOT name "owner"
(it is a ceiling answer, not the policy's owner-role override wording), which
the tests assert in both directions.

## Preserved compatibility contracts (unchanged, re-pinned)

- `404` hides unknown/invisible jobs; `403` only for visible-but-refused
  (unchanged split, unchanged messages).
- Terminal / already-canceling jobs answer `409` before any policy or
  workspace read (order proven with an actor lacking the new ceiling).
- Fail-closed `503` for unresolvable parent/build/template keeps the exact
  gate-63 message wording (`"The workspace build behind this job could not be
  loaded, so its cancel policy is unknown; the cancellation was not
  applied."`), never defaults the flag, cancels nothing.
- Flag `true` preserves authorized cancellations; flag `false` denies
  non-owner-role actors on running jobs; owner-role-only override; denial ⇒
  zero `canceled_at`, zero daemon notification, zero audit row.
- Pending exception (gate-63, main-accepted) still exempts only the flag
  read — now explicitly after BOTH ceilings.
- No route/schema/OpenAPI change: the route's response codes (401/403/404/
  409/503/500) and envelope shapes are all pre-existing on this surface.

## Accepted behavior changes (the point of the gate)

- A `workspace_build` job (pending or running) no longer cancels on
  `provisioner_job` update alone: the parent workspace update decision is now
  required, matching the build surface and Coder.
- The fail-closed `503` for an unresolvable parent row now also covers
  **pending** `workspace_build` jobs: previously the pending exception
  short-circuited before any read; now the ceiling needs the parent, so an
  orphan pending job answers `503` instead of canceling. Fail-closed on an
  unknown authorization target is deliberate (never cancel a build whose
  owner/policy is unknown).

## Files owned by this lane (all changes)

- `crates/libredev-server/src/provisioners/jobs.rs` — `cancel`: extractor
  switch (`AuthContext` + `Authorizer::from_context`), kind gate,
  `resolve_build_workspace` + new `require_parent_workspace_update` helper +
  policy call, sequenced before `cancel_provisioner_job`; module/handler docs.
  Everything after the ceiling (guard inputs, policy arguments, mutation,
  audit, response) unchanged.
- `crates/libredev-server/src/builds/cancel_policy.rs` — minimal shared
  changes only: `WORKSPACE_BUILD_JOB_TYPE` now `pub(crate)` (caller-side kind
  gate, identical label); new `BuildWorkspaceFacts` + `resolve_build_workspace`
  (full parent facts, fail-closed `503` moved here with the byte-identical
  message); `enforce_provisioner_job_cancel_policy` now takes the resolved
  `&BuildWorkspaceFacts` and no longer kind-gates/resolves internally; docs
  updated. `enforce_cancel_policy` (build surface), `decide_running_job`, the
  flag read, and the unit tests' truth table untouched.
- `crates/libredev-server/tests/workspace_cancel_policy_pg.rs` — generic
  allow-cases granted BOTH role ceilings; owner-denied case additionally
  asserts the policy message names the owner-role override (proving the owner
  floor passed the new ceiling); PAT-matrix test extended with the
  parent-workspace scope intersection (job-pinned `provisioner:daemon` PAT
  refused `403`, not `404`, under flag `true`) and a dual-scope dual-pinned
  PAT completing the matrix. New tests:
  `generic_parent_workspace_ceiling_applies_to_running_and_pending_jobs`
  (running deny, terminal-409-precedes-ceiling, pending deny, grant-flips-to-
  allow), `generic_parent_workspace_allowlist_pin_intersects_the_ceiling`,
  `generic_owner_role_does_not_bypass_the_workspace_ceiling`,
  `generic_store_level_cancellation_is_outside_the_route_gate`.
- `crates/libredev-server/tests/provisioner_jobs_api_pg.rs` —
  `provisioner_job_cancel_follows_the_cooperative_state_machine` extended:
  the job-update-only PATCH is now a visible `403` with zero side effects,
  the workspace grant added before the cooperative `canceling` transition.
  New `provisioner_job_cancel_requires_the_parent_workspace_ceiling`: deny
  with job grants only, import-kind unchanged (`200 canceling` on the same
  actor), orphan `workspace_build` ⇒ `503` for a fully job-granted actor,
  allow after the workspace grant.

## Tests written but NOT executed

Per lane restriction nothing was compiled, formatted, or run. The matrices
above were written against the on-disk schemas, fixtures, and engine/credential
contracts re-verified by inspection (generated `status` column semantics,
`scope_pair` mappings, `require_scope` wording, `resolve_workspace_actor`
shape, and the seed helpers' initiator choices so the owner floor never
accidentally authorizes a peer a test expects to be denied).

## Required validation (main)

```
cargo test -p libredev-server          # esp. workspace_cancel_policy_pg,
                                       # provisioner_jobs_api_pg, job_control_pg,
                                       # templates_control_pg (PG suites)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

## Remaining deviations / notes for main sign-off

1. **Order inside the surface** stays LibreDev's (ceilings first, flag last)
   — gate-63 deviation 4, unchanged by design; the new ceiling slots between
   them, so a caller who fails either ceiling never pays the policy reads.
2. The pending exception on the generic surface remains the accepted design
   difference (main sign-off decision 1); this gate moved it strictly after
   both ceilings, which strengthens rather than alters it.
3. `require_scope("workspace:update")` is enforced as a literal in addition to
   the engine's scope intersection (double check, same verdict as the build
   surface's contract); a hypothetical future credential that grants workspace
   updates through the engine without the literal would be refused here —
   identical to how the build surface already behaves.
