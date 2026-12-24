# Insights NULL-tolerant aggregation lane (0054 consumer, server side)

Closes the last follow-up of the connection-audit lifecycle lane:
`crates/libredev-server/src/backfill/insights/reports.rs` inner-joined
`users`, so after migration `0054_connection_audit_lifecycle.sql` made
`connection_logs.user_id` nullable, unknown rows were silently dropped from
the per-user insights reports. The aggregation is now NULL-tolerant:
unknown rows are emitted as an explicit `user_id: null` bucket with no
owner fallback, while named rows stay wire-identical.

Write-only lane: **no build, test, lint, or formatting command was
executed** (see Validation).

## Implementation (`crates/libredev-server/src/backfill/insights/reports.rs`)

### Per-user projection

- `UserActivity` and `UserLatency` model attribution exactly like the
  completed mirror DTOs (`libredev-types::insights`): `user_id`,
  `username`, and `avatar_url` are `Option`al. Field order and serialization
  are unchanged, so named rows (with real `users` rows) serialize byte-for-byte
  as before; unknown rows serialize the explicit JSON `null`s the DTO
  round-trip pins already assert. No `skip_serializing_if` was added — the
  server always sends the attribution keys.
- An *attributed* id whose `users` row is gone serializes with
  `user_id` set and null `username`/`avatar_url` ("the user row is gone"
  state already recognized by `reports/insights-dashboard-ui-lane.md`);
  it is distinct from the unknown bucket, and nothing coalesces one into
  the other or into the workspace owner.

### NULL-tolerant grouping

- `user_activity` and `user_latency` switched from `JOIN users` to
  `LEFT JOIN users`, grouped by `user_id` (Postgres groups all NULL rows
  into one bucket) with `ORDER BY user_id NULLS LAST`: named rows keep
  their existing ascending order unchanged, the unknown bucket sorts last
  deterministically.
- Auditor gate (see below) selects the row set: callers without an
  audit-scope grant get `WHERE u.id IS NOT NULL`, which reproduces the old
  inner join exactly (NULL groups *and* orphaned ids drop out), so member
  output is bit-identical to the pre-0054 server, including the
  report-level observed `template_ids`.

### Read-boundary visibility (auditor/site-only)

- New `unknown_users_visible(authz, organization)` mirrors the
  connection-log/audit resolvers: the bare `audit_log` resource fires only
  on site-level grants (the deployment owner passes via the site
  wildcard), so a site-wide auditor sees the unknown bucket in any report;
  an organization-scoped auditor sees it only when the report is pinned
  (`organization_id=…`) to an organization where `audit_log/read` is
  allowed. A deployment-wide report pinned to no organization pools
  unknowns across tenants, which is exactly why it requires the
  site-level grant.
- Callers with only template/org grants (plain members) keep seeing the
  named rows their grants already exposed (existing posture, unchanged)
  and never the NULL bucket.

### What deliberately did not change

- **Windows/filters:** all routes keep their parsers, defaults, day
  boundaries, `tz_offset`/`timezone` handling, template-scope narrowing,
  and the `sections`/`interval` machinery. Attribution never becomes a
  query parameter.
- **Count-style reports:** `daus` and the template report's
  `active_users` keep `COUNT(DISTINCT user_id)`, which skips NULL —
  unknown activity is not a distinct daily user (the posture both prior
  lane reports documented as "the honest server-side answer"). An
  unknown-only day therefore stays at zero DAUs while the auditor's
  user-activity report shows its seconds.
- **Totals:** `usage_total_seconds` and `apps_usage` never carried
  per-user attribution and include the unknown rows' recorded seconds as
  before — which is what makes an auditor's per-user rows reconcile
  exactly to the template totals (tested).
- **Source filters:** the `workspace_app_stats` branch keeps its
  `user_id IS NOT NULL` filter (its NULL-user rows predate 0054 and stay
  out of every aggregate, keeping recorded totals stable); `agent_stats`
  keeps its documented owner semantics (out of the connection-audit
  scope). Only `connection_logs` NULL rows flow into the unknown bucket.
- `user-status-counts` aggregates over `users`/`user_status_changes` and
  has no end-user attribution; untouched.

## Files changed

- `crates/libredev-server/src/backfill/insights/reports.rs` — structs,
  `unknown_users_visible`, both per-user queries, CTE/count docs.
- `crates/libredev-server/tests/backfill_api.rs` — BF-09/BF-10/BF-11
  plus `seed_workspace_row` / `seed_closed_connection` helpers.
- `reports/insights-null-aggregation.md` (new) and addenda in
  `reports/connection-audit-lifecycle.md`,
  `reports/operational-sdk-families-lane.md`,
  `reports/insights-dashboard-ui-lane.md`.

Not touched: the completed insights DTO/client modules
(`libredev-types/src/insights.rs`, `libredev-client/src/insights.rs`),
any Svelte file, `agents/reports.rs`, `connectionlog/store.rs`,
migrations, generated files, and the OpenAPI surface/inventory (the
backfill insights routes are not in `openapi.json`).

## Contract tests written (NOT executed)

All in `crates/libredev-server/tests/backfill_api.rs` (real `TestPg`,
skips when Postgres is unavailable; none were compiled or run):

- `bf_09_core_insights_emits_unknown_bucket_for_site_scope` — unknown
  versus named users: the named row is asserted byte-identical (exact
  JSON), the unattributed rows form one `user_id`/`username`/`avatar_url`
  null bucket keeping their multi-day sum (18 000s); row-versus-count
  consistency against the template report (`usage_total_seconds` equals
  the summed rows; `active_users` counts named identities only); an
  unknown-only day stays 0 DAUs; latency keeps its named-only
  owner-semantics projection; an empty window emits no rows and no
  phantom bucket.
- `bf_10_unknown_buckets_follow_audit_visibility` — member/auditor
  visibility: a template-read member gets exactly the named rows
  (org-pinned and deployment-wide); an org `audit_log/read` grant reveals
  the bucket only for org-pinned reports and only that org's unknown
  totals; the org grant never answers the bare site-level question; a
  site `audit_log/read` grant reveals it deployment-wide while the
  caller's readable-template scope keeps org B's unknowns out
  (cross-tenant isolation); foreign-organization narrowing stays 403;
  the deployment owner sees every organization's unknowns pooled.
- `bf_11_unknown_rows_have_no_owner_fallback_across_windows` — legacy
  rows without attribution: owner-attributed legacy rows keep the named
  bucket (not rewritten by 0054) while unattributed rows never move into
  the owner's row (owner shows exactly its own 600s, the bucket its own
  totals); template filters apply identically to both buckets; window
  shrinking moves only window-scoped unknown seconds while the named row
  is asserted identical across windows; members see named rows only;
  rows reconcile to template totals; an activity-free window emits no
  rows.

## Validation — STILL REQUIRED

Run, in order (nothing was executed in this lane):

1. `cargo fmt --all` and `cargo clippy --workspace --all-targets -- -D warnings`
2. `cargo test -p libredev-server --test backfill_api` (BF-09..BF-11 need
   a Postgres container; the suite skips cleanly without one)
3. `cargo test -p libredev-server` broadly — the two per-user response
   structs widened; grep found no constructors outside `reports.rs`, and
   `lib.rs` declares `pub mod backfill`, so anything missed would surface
   in the lib build.
4. Wire pin: `cargo test -p libredev-types -p libredev-client` — the
   emitted shape must keep passing the DTO round-trip pins (explicit-null
   unknown rows, unchanged named rows).
