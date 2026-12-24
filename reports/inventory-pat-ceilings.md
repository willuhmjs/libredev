# Inventory reads: deployment-owner shortcuts removed under PAT ceilings

## Root cause

Three inventory read handlers treated the coarse deployment-owner bit as a
fast path that skipped the authorization funnel entirely:

- `provisioners/daemons.rs::list` — the per-row organization filter started
  with `authz.is_deployment_owner() ||`, and
  `require_organization_read` returned `Ok(())` early for owners;
- `users/orgs_handlers.rs::list_organizations` — same
  `is_deployment_owner() ||` row filter;
- `users/groups_handlers.rs::list_all_groups` — same pattern on the
  organization-scoped `group` decision.

`Authorizer::from_context` already attaches the credential's derived scope
to the actor (`actor.scope = auth.authorization_scope()`), and the engine
intersects every role Allow with it. The owner bit is likewise already
faithfully modeled: `authorization::resolve` injects a Site-level
`*/*` wildcard for owners, so a *full-scope* owner credential
(`libredev:all` or a session) receives an unconditional Allow through the
normal funnel. The handler-level shortcuts therefore bought nothing except
a bypass: a pinned (`resource:<uuid>`) owner PAT, a narrowly scoped owner
PAT, and even an explicit deny at a voting level all saw the complete
unfiltered inventory — organization rows, group rows, daemon rows, and
attached `current_job`/`previous_job` payloads from organizations the
credential contract should never reach.

A fourth leak sat behind the owner row filter in `daemons.rs`:
`attach_current_jobs` joined `provisioner_jobs` purely on `worker_id`. The
claim plane pins leases to the daemon's own organization today, but queue
drift (an organization move or operator surgery on `worker_id`) would have
disclosed a foreign job's id and status through an otherwise-visible daemon
row — even for non-owner callers whose row filter had correctly hidden the
foreign organization.

## Implementation

Owned changes are limited to:

- `crates/libredev-server/src/provisioners/daemons.rs`
- `crates/libredev-server/src/users/orgs_handlers.rs`
- `crates/libredev-server/src/users/groups_handlers.rs`
- `crates/libredev-server/tests/provisioner_jobs_api_pg.rs`
- `crates/libredev-server/tests/orgs_groups.rs`
- this focused report

`GET /provisioners` (`daemons.rs`):

- the row filter now always evaluates
  `authz.decision(Read, organization.with_id(row_org).in_org(row_org))`;
  the owner shortcut is gone. Nothing else changed in the projection:
  per-row RBAC filtering, existence hiding (rows outside the allowed set
  are dropped, never counted — the response is the plain filtered array),
  the PSK/session nil-`key_id` reporting, and the `status`/`q`/`limit`
  filters all behave exactly as before;
- `require_organization_read` keeps the explicit organization precheck (an
  explicit `organization_id` the caller cannot read is still an explicit
  403, not an empty success) but always calls `authz.require`, so the
  precheck enforces the ceiling instead of skipping it for owners;
- `attach_current_jobs` now selects the job's `organization_id` and only
  discloses a `current_job`/`previous_job` when the job's own organization
  passes the same `read organization` decision (one decision per distinct
  job organization). Same-org attachments — the only ones the claim plane
  can legitimately produce — ride the decision that already admitted the
  daemon row, so the allowed row set and the attachment set always answer
  one projection. A drifted foreign-organization row is withheld
  fail-closed rather than leaking through the daemon.

`GET /organizations` (`orgs_handlers.rs`) and `GET /groups`
(`groups_handlers.rs`):

- the `is_deployment_owner() ||` shortcuts are removed; every row answers
  its per-row decision (`organization` with the concrete id attached,
  `group` organization-addressed) with the credential scope intersected.
  The response shapes (`{"organizations": [...]}`, `{"groups": [...]}`) and
  ordering are unchanged; there is no separate total-count field, and the
  emitted arrays are exactly the allowed set.

What the funnel now guarantees on all three surfaces, owner included:

- `libredev:all` credentials and sessions: no derived scope, the injected
  site wildcard answers Allow everywhere — the historical owner view,
  byte-for-byte (pinned by tests below);
- a broad `read` owner PAT: pair `("*", read)` unpinned → the same full
  read projection;
- an org-pinned owner PAT (`read` + `resource:<orgA>`): rows and counts in
  organization A only, and attached jobs only from organization A — an
  org-B job leased by an org-A daemon is withheld;
- restricted read scopes (e.g. `audit_log:read`) and empty scope lists:
  empty inventories, explicit 403 on organization-filtered requests;
- an explicit Site-level deny on `organization`/`group` read: hides rows
  from the owner session and full-scope owner PAT alike (deny-overrides
  within the level), restoring on removal.

## Tests

`tests/orgs_groups.rs` — `og_09_inventory_lists_honor_owner_pat_ceilings`
(real Postgres, org A/org B, one group per organization): owner session and
`libredev:all` PAT regression; broad `read` PAT; org-A-pinned PAT (org rows
and group rows project to A only, counts included); `audit_log:read` and
empty PAT (both lists empty); site-level explicit denies on owner
(`organization` read + `group` read) hide everything from session and full
PAT, removal restores the view.

`tests/provisioner_jobs_api_pg.rs` —
`provisioner_inventory_ceilings_follow_the_owner_pat_scope` (real Postgres,
org A/org B): three daemons (`tf-held`, `tf-drifted` in A; `tf-foreign` in
B), a same-org current lease and same-org terminal history on `tf-held`, and
a drifted org-B terminal job leased by the org-A daemon `tf-drifted`.
Session/`libredev:all`/`read` credentials see all three rows with all
attachments (full-body equality across the three — owner regression);
the org-A-pinned owner PAT sees exactly `tf-drifted` + `tf-held`, keeps the
same-org `current_job`/`previous_job`, and gets `previous_job: null` for
the drifted row (cross-org attached-job hiding); `audit_log:read` and empty
PATs see `[]` and take 403 on both `?organization_id=` prechecks; a
site-level deny empties the inventory for session and full-scope PAT, and
removal restores the byte-identical owner view.

Results (focused suites + gates): pending — this lane is write-only, the
commands below have not been executed here and must be run before the lane
can be considered green:

- `cargo test -p libredev-server --test provisioner_jobs_api_pg
  --test orgs_groups --test authorization --test provisioner_routes`: not run
- `cargo test -p libredev-server --lib provisioners::daemons`: not run
- `cargo fmt --check`, `git diff --check`: not run
