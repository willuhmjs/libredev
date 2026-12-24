# Workspace-cancel policy enforcement lane — `templates.allow_user_cancel_jobs` becomes real

Closes the audited `allow_user_cancel_jobs` gap: the column existed since
`crates/libredev-db/migrations/0001_baseline_core.sql:358`
(`boolean NOT NULL DEFAULT true`) with **zero runtime consumers**, so
`POST/PATCH /builds/{buildId}/cancel` authorized solely with the
`workspace:update` credential scope plus the workspace `Action::Update`
RBAC grant and then called `cancel_provisioner_job` directly. A stored
`false` was inert and the default `true` masked the gap. This lane adds an
independently designed template-policy decision into the cancellation path,
layered **on top of** (never replacing) the existing workspace
credential/PAT/RBAC ceiling, and evaluated strictly before the one
provisioner mutation so a denial produces zero side effects. Coder
(`coderd/workspacebuilds.go:895-909,1020-1040`,
`coderd/database/dbauthz/dbauthz.go:9298-9318`) was consulted as a
behavioral reference only under `LICENSE.enterprise`; nothing was copied.
No migration is needed (the column exists); no generated file, OpenAPI
surface/inventory, authorization core, `templates/store.rs`, template
handlers/scheduling, `libredev-types`, `libredev-client`, Svelte, `boot.rs`,
or `libredev-config` file was touched. Date: 2026-12-23.

## Selected truth table

The policy decision runs last — after `require_scope("workspace:update")`,
the build/workspace 404 loads, `require_workspace_action(Update)` (unchanged
403-when-readable / 404-when-invisible existence hiding), the terminal-job
409 guard (`cancel_job_guard`), and the `expect_status` 409 check — and
immediately before `cancel_provisioner_job`. The flag can only ever deny
further than the ceiling already did; it never grants anything by itself.

| job status    | `allow_user_cancel_jobs`               | actor                                             | verdict |
|---------------|----------------------------------------|---------------------------------------------------|---------|
| pending       | not consulted (template read skipped)  | ceiling holder (any of the above paths passed)     | allow   |
| running       | `true`                                 | ceiling holder                                     | allow   |
| running       | `false`                                | owner-role user (`users` role `owner`)             | allow (override) |
| running       | `false`                                | workspace owner without the owner role             | 403 `FORBIDDEN` (amended: strict Coder parity — see handoff 2) |
| running       | `false`                                | everybody else (e.g. an org role granting `workspace` update) | 403 `FORBIDDEN` naming the override path |
| any reachable | template row missing                   | anyone                                             | 503 `UNAVAILABLE`, nothing canceled — never defaulted to `true` |
| any reachable | storage failure on the flag read       | anyone                                             | storage error propagates (5xx) |

Design semantics, each explicit rather than accidental:

* **Pending exception (deliberate, coder-parity).** A pending job has no
  worker and has touched no provider resources, so canceling it is
  non-destructive; the prohibition — whose purpose is stopping users from
  aborting in-flight infrastructure changes — does not apply. The exception
  is the first branch of `enforce_cancel_policy` and skips the flag read
  entirely. Any non-pending status (defensively including unknown/future
  statuses) always goes through the flag.
* **Owner-role override (amended to strict Coder parity).** This lane
  originally widened Coder's owner-role-only override to also honor
  workspace ownership; the joint review reverted that (handoff 2 is
  resolved): `CancelActorFacts::may_override` is exactly the owner-role
  predicate now — Coder's API path and dbauthz layer both refuse even the
  workspace's own owner on a running job while the flag is `false`.
  `is_workspace_owner` remains in the facts struct only as an honest log
  fact derived from authoritative rows. See
  `reports/workspace-cancel-policy-store-enforcement.md`.
* **Soft-deleted templates still govern.** The focused flag read omits
  `deleted_at IS NULL` on purpose: deleting a template must not silently
  revert its workspaces' running builds to the default-`true` behavior the
  audit flagged as masking.
* **Fail-closed honesty.** A missing template row (FK-impossible while
  `workspaces.template_id` holds, honest if data ever breaks) answers
  `503 UNAVAILABLE` with nothing canceled; the column itself is
  `NOT NULL`, so a read can only ever yield `true`, `false`, or an error —
  there is no "unknown, assume the default" state (pinned by a test).
* **Credential ceilings keep precedence in both directions.** The
  `workspace:update` scope gate and the PAT `resource:` allow-list
  intersection (attached via `resolve_workspace_actor`) run before the
  policy; a `true` flag never widens a restricted token, and a denial at
  the ceiling never reaches the policy read.
* **Read-then-act window.** The flag is read per request (no cache) and is
  not re-checked by `provisionerd`'s cooperative primitive, so an
  administrator flipping the flag microseconds before an in-flight cancel
  may race it. Accepted as narrow and non-lethal; deep enforcement is a
  handoff item (below).

## Files owned by this lane

- `crates/libredev-server/src/builds/cancel_policy.rs` — **new** module,
  the column's only consumer:
  - Module docs carry the ceiling order, the truth table, and the design
    notes (pending exception rationale, override semantics, soft-delete
    stance, fail-closed honesty).
  - `CancelActorFacts { is_workspace_owner, has_owner_role }` with
    `from_identity(user_id, has_owner_role, workspace_owner_id)`; facts come
    from the authenticated `UserRecord` and the reloaded `WorkspaceRow`,
    never from the flag.
  - `decide_running_job(Option<bool>, CancelActorFacts) -> Result<Decision, Error>`:
    pure policy core (`TemplateAllows` / `OwnerOverride` / `403` / `503`),
    unit-tested against the full truth table.
  - `fetch_allow_user_cancel_jobs(pool, template_id)`: the focused owned
    query reading exactly `templates.allow_user_cancel_jobs` by id; does
    **not** touch `workspaces::store::fetch_template` (display/authz
    projection) or `templates/store.rs`.
  - `enforce_cancel_policy(pool, job_status, workspace, auth)`: pending
    short-circuit, then flag read + decision; performs no mutation.
- `crates/libredev-server/src/builds/mod.rs` — minimal registration and
  integration only: `pub(crate) mod cancel_policy;`; the
  `cancel_policy::enforce_cancel_policy(...)` call inserted in
  `cancel_build` between the `expect_status` check and
  `cancel_provisioner_job`; doc-comment updates. No other behavior in this
  file changed (state-machine order, existence hiding, guards, and the
  cancellation primitive are byte-for-byte intact).
- `crates/libredev-server/tests/workspace_cancel_policy_pg.rs` — **new**
  Postgres matrix (see below).
- `reports/workspace-cancel-policy-enforcement.md` — this report.

## Tests added (written, NOT executed — see validation)

Pure truth-table units in `cancel_policy.rs`: flag-true allow for any
ceiling holder; flag-false non-owner `403`; owner-role override (the only
override — workspace ownership alone is denied, amended); missing-template
fail-closed `503` (never defaulting); the override fact is the owner role
alone and the ownership fact derives from the owner id, not the caller.

`workspace_cancel_policy_pg.rs` (real router + real Postgres, `TestPg`
skip-when-absent harness like `job_control_pg.rs`):

1. `flag_true_preserves_authorized_non_owner_cancel_of_running_jobs` —
   org-role `workspace update` peer on a running job → 200, job enters
   `canceling` (the permitted path still runs the primitive).
2. `flag_false_denies_non_owner_running_cancel_without_side_effect` — the
   audited gap: same peer → 403 naming the owner path; `status=running`,
   `completed_at IS NULL`, `canceled_at IS NULL` afterwards (no provisioner
   cancellation side effect); `expect_status` mismatch stays a pre-policy
   409.
3. `flag_false_denies_the_workspace_owner_without_the_owner_role` (amended:
   was `flag_false_allows_the_workspace_owner_override`) — member owner,
   running → 403 naming the owner-role path, nothing canceled.
4. `flag_false_allows_the_owner_role_override` — owner-role user holding the
   *same* org grant as the denied peer → 200 (isolate role as the
   differentiator).
5. `flag_false_keeps_pending_cancellation_explicitly_allowed` — pre-state
   pinned to `pending`, same denied-peer → 200 canceled (explicit pending
   exception, not an accident of the running rule).
6. `flag_never_grants_and_visibility_split_is_unchanged` — same-org
   ungranted peer and cross-org outsider keep the fixed 404 under both flag
   values; read-only grantee keeps the pre-policy 403; nothing moves.
7. `pat_scope_and_resource_ceilings_outrank_the_flag` — real minted PATs:
   `read`-scoped PAT → 403 at the scope gate; `workspace:update` PAT
   allow-listed only to a foreign id → 404 despite flag `true`; matching
   scope + `resource:<workspace_id>` allow-list → 200. Job untouched on
   each refusal.
8. `stored_column_drives_the_verdict_and_cannot_be_nulled` — flipping the
   same template false→false-again/true flips the verdict for the same
   actor (stored value, not default, drives it); `SET allow_user_cancel_jobs
   = NULL` is rejected by the NOT NULL constraint (the honesty guarantee
   against the masking default).

## Validation status

**Not validated.** This lane operated under a write-only restriction: no
`cargo build`/`clippy`/`test`, no migration run, nothing compiled. Required
follow-ups: `cargo test -p libredev-server` (unit + the new
`workspace_cancel_policy_pg`), the existing `job_control_pg` cancellation
suite (its peer-cancels-pending and owner-cancels-running flows are
expected to pass unchanged because the flag default is `true`), and
`cargo fmt`/clippy-pedantic triage of the new module.

## Joint-review handoffs

1. **Deep enforcement point — RESOLVED by the generic-surface lane
   (`reports/workspace-cancel-policy-store-enforcement.md`).**
   `src/provisioners/jobs.rs` (the generic provisioner-job cancel API) also
   called `cancel_job_guard` + `cancel_provisioner_job` without template
   policy, and it could target `workspace_build` jobs. The follow-up lane
   closed that by calling the same `builds::cancel_policy` core
   (`enforce_provisioner_job_cancel_policy`) before the mutation on that
   surface too (kind-scoped to `workspace_build`, identity from
   authoritative rows, fail-closed on unresolvable identity), rather than
   hooking the provisioner store itself — Coder enforces at its dbauthz
   `CancelProvisionerJob`; the LibreDev analogue keeps trusted internal
   paths (prebuilds pool-deletion transaction, provisionerd daemon plane)
   outside the user-facing gate by construction.
   `templates/control.rs` cancels only import/dry-run-version jobs (a
   different coder-parity policy family, no flag involved; its queries are
   `job_type`-filtered, so they can never target `workspace_build` jobs) and
   is untouched.
2. **Override semantics vs Coder — RESOLVED by the generic-surface lane
   (`reports/workspace-cancel-policy-store-enforcement.md`).** This lane
   had let the *workspace owner* override a `false` flag; the project
   objective is Coder behavioral parity, so the follow-up lane reverted
   `CancelActorFacts::may_override` to the `has_owner_role` predicate alone
   and flipped `flag_false_allows_the_workspace_owner_override` (test 3) to
   `flag_false_denies_the_workspace_owner_without_the_owner_role` expecting
   403 — on both the build and the generic surface. The pending exception
   (test 5, same peer on a pending job) was orthogonal to that choice and
   stays either way.
3. **Management lane wiring.** The management lane exposes
   `allow_user_cancel_jobs` as a DTO boolean defaulting true; this lane
   reads the column directly via its own query. Joint review must confirm
   the management write path updates the same `templates` column (no cache
   or projection in between — `enforce_cancel_policy` reads live per
   request).
4. **Terminal-status mapping difference (documented, unchanged).** Coder
   answers 400 for already-completed/canceled jobs on cancel; LibreDev
   answers 409 via `cancel_job_guard`. The policy intentionally sits after
   that guard so the existing wire contract and the `expect_status` 409 are
   unchanged.
5. **Auditability.** Policy outcomes log at `tracing::debug` with actor,
   workspace, template, and decision basis; the cancel endpoint has no
   audit event today (only the state escape hatch does). If joint review
   wants denied-cancel attempts in the audit trail, that is a follow-up in
   whichever lane owns cancellation auditing.
6. **Response-envelope note.** A flag-`false` denial adds a new `403`
   `FORBIDDEN` body (standard spec-17 envelope, message naming the
   workspace-owner/owner-role override path) on an existing route; the
   OpenAPI surface/inventory lane should confirm no docs regeneration is
   required (no schema or route change).
