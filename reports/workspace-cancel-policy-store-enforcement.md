# Generic provisioner-job cancel — workspace-build policy enforcement (closes the gate-60 bypass)

Closes handoff 1 of `reports/workspace-cancel-policy-enforcement.md`
(gate 60): `POST|PATCH /provisioner-jobs/{job}/cancel` in
`crates/libredev-server/src/provisioners/jobs.rs` called
`cancel_job_guard` + `cancel_provisioner_job` without reading
`templates.allow_user_cancel_jobs`, so a caller holding org-level
`provisioner_job` update could cancel a running `workspace_build` job on a
template stored with the flag `false` — exactly the audited gap, reached
through the generic queue API instead of `/builds/{id}/cancel`. This lane
routes that surface through the **same** `builds::cancel_policy` truth
table, and simultaneously executes the joint-review parity decision from
gate-60 handoff 2: the override of a `false` flag is now **owner-role only**
(strict Coder parity), reverting gate 60's workspace-owner widening on **both**
surfaces. Coder (`coderd/database/dbauthz/dbauthz.go`
`UpdateProvisionerJobWithCancelByID`,
`coderd/workspacebuilds.go` `CancelWorkspaceBuild` /
`verifyUserCanCancelWorkspaceBuilds`) was consulted as a behavioral
reference only under `LICENSE.enterprise`; nothing was copied. No migration,
generated file, OpenAPI surface/inventory change, authorization-core change,
route, `boot.rs`, or `libredev-config` edit. Date: 2026-12-23.

## Cancellation call-path inventory (inspected before choosing the enforcement point)

| # | Path | Kind targeted | Mutation | Status after this lane |
|---|------|---------------|----------|------------------------|
| 1 | `POST\|PATCH /builds/{buildId}/cancel` (`builds::cancel_build`) | workspace build | `cancel_provisioner_job` | Gated by gate 60 (`enforce_cancel_policy`); core semantics changed only by the parity revert (owner-role-only override) |
| 2 | `POST\|PATCH /provisioner-jobs/{job}/cancel` (`provisioners::jobs::cancel`) | **any queue kind, incl. `workspace_build`** | `cancel_provisioner_job` | **Now gated** by `cancel_policy::enforce_provisioner_job_cancel_policy` — kind-scoped to `workspace_build`, evaluated after the RBAC ceiling + 409 guard, strictly before the mutation |
| 3 | `POST /versions/{id}/cancel` (`templates/control.rs::cancel_import`) | fetch filters `job_type = 'template_version_import'` and only ever cancels `version.import_job_id` | `cancel_provisioner_job` | Cannot reach `workspace_build` rows (verified `job_type` filter, control.rs:263/565); different policy family — untouched |
| 4 | `POST /versions/{id}/dry-run/{job}/cancel` (`cancel_dry_run`) | fetch filters `job_type = 'template_version_dry_run' AND template_version_id = …` (control.rs:248) | `cancel_provisioner_job` | Cannot reach `workspace_build` rows; untouched |
| 5 | `prebuilds::store::delete_member_workspace_tx` (pool retirement / stale-version deletion) | workspace-build jobs of prebuild members | direct `UPDATE provisioner_jobs SET canceled_at = now()` inside the system transaction | **Trusted internal path — intentionally un-gated.** System-initiated (prebuilds system user), no HTTP surface; gating it would block legitimate pool teardown. The gate is a request-path policy, not a store trigger, so this lane cannot "accidentally block" it |
| 6 | `libredev-provisionerd` store plane (`PgStore::cancel_job`, daemon reaper/acquirer) | daemon-plane cooperative completion of any job | store `cancel_job` | Daemon-key-authenticated plane, not user-reachable; unchanged (out of lane) |
| 7 | Grep audit of every `UPDATE provisioner_jobs` in `libredev-server` | — | — | Only the paths above plus tag stamping (`templates/job_tags.rs`), `initiator_kind` stamping (`prebuilds`, `scheduler/runner`), and error labeling (`builds/project.rs`). No server-side timeout/reaper cancels workspace-build jobs (auto-stop/deadlines enqueue stop builds, they do not cancel jobs). No other user-reachable `canceled_at` writer exists |

## Selected enforcement point

Coder enforces inside its dbauthz `CancelProvisionerJob` wrapper because
every Coder API mutation flows through the authz-wrapped querier. LibreDev's
authoritative funnel for *user* cancellation of a workspace build is the two
HTTP handlers (1 and 2); the shared primitive
`builds::cancel_provisioner_job` is deliberately **not** the gate because
it is (a) reused by the untouched template import/dry-run family, whose
policy rules differ, and (b) the same `PgStore::cancel_job` primitive the
trusted lanes conceptually share. A trusted-caller marker threaded through
the primitive would be ambient authority — every future internal caller
would have to be classified, and a missed classification either blocks
system behavior or reopens the bypass. Instead both user-facing handlers
call **one** policy core before the mutation, and the trusted paths stay
outside the request pipeline by construction (rows 5–6). New user-facing
cancel surfaces must call the core; the shared module docs say so.

Ordering on the generic surface (unchanged pieces byte-identical):

`fetch_job` 404 → `provisioner_job` read/update RBAC (404-hides / 403-refuses,
PAT scope ∩ `resource:` allow-list already intersected by the `Authorizer`)
→ terminal 409 guard (`cancel_job_guard`) → **template policy**
(403/503, zero side effects) → `cancel_provisioner_job` (the only mutation:
`canceled_at` stamp + daemon notification) → re-fetch → audit record →
response. A denial — or a fail-closed `503` — never reaches the mutation,
never stamps `canceled_at`, notifies no daemon, and records no audit row.

## Generic-surface truth table (identical core to the build surface)

| job status | flag | actor | verdict |
|------------|------|-------|---------|
| any non-`workspace_build` kind | not consulted (returns before any read) | ceiling holder | allow (import/dry-run unchanged) |
| pending (`workspace_build`) | not consulted | ceiling holder | allow — explicit pending exception |
| running | `true` | ceiling holder | allow |
| running | `false` | owner-role user | allow (the only override) |
| running | `false` | workspace owner without the owner role | 403 (parity decision) |
| running | `false` | everybody else | 403 naming the owner-role path |
| running | unknown — template row missing **or** build/workspace row unresolvable | anyone | 503, nothing canceled — never defaulted |

Workspace, owner, and template identity resolve from
`workspace_builds JOIN workspaces` keyed by the path-pinned job id (the id
the RBAC ceiling already authorized) — never from caller-supplied identity.
The owner-role bit is `Authorizer::is_deployment_owner()`, derived from the
authenticated credential — the same `users` role bit the build surface reads
through `AuthContext`.

## Parity decision executed (gate-60 handoff 2)

`CancelActorFacts::may_override` is now exactly `has_owner_role`. Coder's
API path (`verifyUserCanCancelWorkspaceBuilds`) and its dbauthz gate both
refuse the workspace's own owner without the owner role on a running job,
and no authoritative LibreDev policy required the widening, so it was
reverted rather than left as an approved deviation. Updated in lockstep:
the pure helper and its unit tests, the build-route Postgres test
(`flag_false_allows_the_workspace_owner_override` →
`flag_false_denies_the_workspace_owner_without_the_owner_role` expecting
403 + zero side effects), the generic-route Postgres matrix (same refusal
there), module docs, and the gate-60 report (amended in place).
`is_workspace_owner` stays in the struct only as an honest log fact; the
code comment forbids widening without an approved deviation.

## Remaining deviations from Coder — for main-agent review

1. **Pending exception on the generic surface.** Coder's dbauthz cancel gate
   does not branch on job status (a pending workspace-build job under flag
   `false` still requires the owner role via the generic API), while its
   dedicated build-cancel API exempts pending. LibreDev keeps the explicit
   pending exception on **both** surfaces (one policy core, one answer;
   a pending job has touched no provider resources and the actor still
   needs the full generic ceiling). Chosen deliberately in this lane's
   brief; if strict per-surface parity is preferred, drop the pending
   short-circuit from the *generic* entry only — the unit/PG matrices pin
   the current choice on both routes.
2. **Generic ceiling remains `provisioner_job` update.** Coder's dbauthz
   gate *also* requires `update workspace` on the resolved workspace inside
   the same call. This lane preserved the existing LibreDev ceiling per its
   brief (close the flag bypass without re-cutting RBAC); adding a
   workspace-update requirement to the generic route would be a separate
   authorization change for whoever owns `provisioner_job` grants.
3. **Error-code mapping.** Unresolvable build/template answers `503`
   (Coder: internal `500`/`503` shapes); terminal jobs keep LibreDev's
   `409` (Coder: `400`). Both are pre-existing LibreDev wire contracts
   (gate-60 handoff 4) intentionally left byte-identical.
4. **Check order inside the surface.** Coder evaluates the flag *before*
   its workspace authorization; LibreDev layers the policy *last* (after
   the full ceiling and 409 guard) so the 404/403 existence-hiding split
   and terminal-guard answers never change. Verdict-equivalent for allows;
   a caller who fails the ceiling never pays the policy reads.
5. **Denial message.** LibreDev's spec-17 envelope names "an owner-role
   administrator"; Coder's text is "Owner role is required". Semantics
   identical; the PG matrix pins only the "owner" naming guarantee.

## Files owned by this lane (all changes)

- `crates/libredev-server/src/provisioners/jobs.rs` — enforcement call
  inserted between `cancel_job_guard` and `cancel_provisioner_job` in
  `cancel`; module/handler docs extended. RBAC split, scope precheck,
  409 guard, audit, and response shape untouched.
- `crates/libredev-server/src/builds/cancel_policy.rs` — shared core: new
  `enforce_provisioner_job_cancel_policy` + `fetch_workspace_for_build_job`
  (authoritative `workspace_builds JOIN workspaces` identity resolution,
  fail-closed on missing rows, kind-scoped to `workspace_build`);
  `may_override` → owner-role only; denial message names owner-role only;
  module docs now document both surfaces, the trusted-path stance, and the
  parity decision; unit tests updated (owner-without-role denied, override
  predicate is the role alone, ownership fact derives from rows).
- `crates/libredev-server/src/builds/mod.rs` — doc-only: `cancel_build`
  now states owner-role-only override and the shared generic gate. No code
  change (the shared implementation already lived in `cancel_policy`; no
  refactor was needed).
- `crates/libredev-server/tests/workspace_cancel_policy_pg.rs` — mounted
  `provisioners::routes()` beside the build routes; added the generic-route
  matrix (below); flipped the workspace-owner test to the parity verdict;
  generalized `start_job`/`job_state_of`; added import/orphan job seeds.
- `reports/workspace-cancel-policy-enforcement.md` — amended in place:
  truth table, override-semantics note, test 3, handoffs 1 and 2 marked
  resolved with pointers here.
- `reports/workspace-cancel-policy-store-enforcement.md` — this report.

## Tests written (NOT executed — see validation)

Pure units in `cancel_policy.rs`: flag-true allow for any ceiling holder;
flag-false `403` for a non-owner grantee **and for the workspace owner
without the owner role** (parity); owner-role allow (with and without
ownership); missing template fail-closed `503`; override predicate is the
owner-role bit alone; ownership fact derives from the owner id.

`workspace_cancel_policy_pg.rs` (real router + real Postgres, skip when
Postgres is absent) — build route (updated): flag-true running-job cancel
preserved; flag-false peer denial with zero side effects (+ `expect_status`
409 still pre-policy); **owner-without-role now denied 403**; owner-role
override allowed; pending exception; visibility split unchanged; PAT
ceilings; stored-column honesty/NOT NULL. Generic route (new):

1. `generic_flag_true_preserves_authorized_non_owner_cancel_of_running_jobs`
   — granted `provisioner_job` updater → 200, job enters `canceling`.
2. `generic_flag_false_denies_non_owner_running_cancel_without_side_effect`
   — the closed bypass: 403 naming the owner path, `status=running`,
   `canceled_at IS NULL`; terminal job keeps the pre-policy 409.
3. `generic_flag_false_denies_the_workspace_owner_without_the_owner_role`
   — the parity decision on the generic surface too.
4. `generic_flag_false_allows_the_owner_role_override` — role isolated as
   the differentiator.
5. `generic_flag_false_keeps_pending_cancellation_explicitly_allowed`
   — explicit pending exception on the generic route.
6. `generic_flag_never_grants_and_visibility_split_is_unchanged` — ungranted
   same-org and cross-org keep 404 under both flags; read-only grantee keeps
   the ceiling's 403; nothing moves.
7. `generic_pat_ceilings_outrank_the_policy` — `read` PAT → 403 at the
   scope intersection; `provisioner:daemon` PAT pinned to a foreign id →
   404 despite flag `true`; PAT pinned exactly to the job id passes the
   ceiling yet still meets the flag (403 false → 200 true). Job untouched
   on every refusal.
8. `generic_other_job_kinds_are_unchanged_by_the_flag` — running
   `template_version_import` job still cancels under flag `false` (policy
   returns before any read); the workspace build stays untouched.
9. `generic_unresolvable_build_row_fails_closed` — seeded orphan
   `workspace_build` job → 503 under both flag values, job untouched
   (unknown policy never defaults, resolution precedes the flag read,
   mirroring Coder's order).

## Validation status

**Not validated.** Write-only lane: no `cargo build`/`clippy`/`test`, no
migration run, nothing compiled. Required follow-ups before merge:

- `cargo test -p libredev-server` — must include the unit tests in
  `builds::cancel_policy`, `--test workspace_cancel_policy_pg` (updated
  build matrix + new generic matrix), the generic provisioner-job suites
  (`--test provisioner_jobs_api_pg`, incl. its cooperative-cancel and owner
  PAT-ceiling flows), and `--test job_control_pg` (its peer-cancels-pending
  and owner-cancels-running build flows must stay green: the flag default
  is `true`, so those flows skip the policy by the flag, not by accident);
  plus the template control suite `--test templates_control_pg` (import/
  dry-run cancel family unchanged).
- `cargo fmt` and the workspace clippy-pedantic triage over the two touched
  source files and the test file.

## Joint-review handoffs

1. **Gate-61 management writes (verified in code, review for confirmation).**
   The only two write paths for the flag — `templates/store.rs`
   (`UPDATE templates … allow_user_cancel_jobs = COALESCE($15, …)`, the
   management PATCH surface) and `workspaces/scheduling.rs`
   (`allow_user_cancel_jobs = COALESCE($11, …)` on the template-schedule
   update) — mutate the same `templates` column this policy reads live,
   per request, with no cache or projection in between. No DTO-side
   defaulting can mask a stored `false`.
2. **Audit policy decision (carried from gate 60, still open).** Denials
   (RBAC, policy `403`, fail-closed `503`) produce **no** audit row on
   either surface — the generic route records `Stop(provisioner_job)` only
   after the mutation actually happens, matching the pre-existing shape.
   If denied workspace-build cancel attempts must enter the audit trail,
   that is a decision for whichever lane owns cancellation auditing; this
   lane deliberately kept side-effect ordering (zero side effects on
   denial) rather than adding a pre-mutation write.
3. **Response-envelope note.** The generic route gains the policy `403`
   (message naming the owner-role override) and a fail-closed `503` body;
   no route, schema, or OpenAPI surface/inventory change — the surface lane
   should confirm no docs regeneration beyond the existing envelope docs.
4. **Pending-exception and generic-ceiling deviations** (items 1–2 above):
   explicit sign-off or follow-up wanted, since both are intentional
   differences from Coder documented in code and here.
