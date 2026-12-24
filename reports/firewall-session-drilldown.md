# Agent Firewall session drill-down — implementation handoff

## Scope

This lane added session-by-ID and session-log reads to the existing firewall
module and a session drill-down to the Svelte network-decision timeline. It
reuses `agent_network_sessions`, `agent_network_decisions`, `NetworkSession`,
`Decision`, and `DecisionPage`; it does not change policy enforcement,
ingestion, or audit-event writes. No generated files, OpenAPI surface files,
`libredev-client/src/endpoints.rs`, or shared router files were edited.

## Exact HTTP contract (all paths relative to `/api/v1`)

### `GET /organizations/{organization}/network/sessions/{session_id}`

Returns one `NetworkSessionDetail` JSON object. The existing `NetworkSession`
fields are flattened into the object:

- `id`, `agent_id`, `workspace_id`, `organization_id`, `owner_id`
- `confined_process_name`, `last_sequence_number`, `started_at`, `updated_at`
- `agent_name`, `workspace_name`, `workspace_owner` (`string | null`)
- `can_read_workspace` (`boolean`)

The three display-name fields are populated (and links are rendered) only
when the caller also has `workspace/read` over the session's actual workspace
owner; otherwise they are JSON `null`. Audit
access alone does not disclose those navigation fields. The base session and
log reads use the existing owner/auditor posture: an organization member sees
only their own sessions, an `audit_log/read` holder sees all sessions in that
organization, and a non-member without audit authority receives the canonical
403. A session id under the wrong organization, another owner's id for a plain
member, or an unknown id is 404 (existence hiding).

### `GET /organizations/{organization}/network/sessions/{session_id}/logs`

Returns the existing `DecisionPage` envelope:

```json
{
  "decisions": [/* existing Decision objects */],
  "next_sequence_number": 123
}
```

Rows are ordered by ascending server-assigned `sequence_number`. Query
parameters are:

- `after`: exclusive lower sequence bound (default `0`)
- `before`: exclusive upper sequence bound
- `limit`: default `200`, capped at `1000` using the existing decision-page
  limit behavior
- `decision`: optional `allow` or `deny`

When `before` is present, the effective lower bound (`after`, defaulting to
`0`) must be less than `before`; malformed, negative, or reversed bounds are
400. `next_sequence_number` is the last
returned row's sequence, or the request's `after` value for an empty page. An
empty session returns an empty page; an unknown or hidden session returns
404. The same read-boundary redaction as the decision feed strips URL
userinfo and removes deny-side rule attribution.

The existing organization and per-agent decision feeds also accept an
optional `session_id` UUID filter. It narrows rather than widens the existing
owner/auditor scope; malformed UUIDs are 400. The existing `firewall.ts`
client was deliberately left untouched.

## Typed site client

New module: `site/src/lib/api/firewall-sessions.ts` (no registration is needed
because the drill-down imports it directly).

- `getNetworkSession(organizationId, sessionId)`
- `fetchNetworkSessionLogs(organizationId, sessionId, query)`
- `NetworkSessionDetail`, `SessionLogQuery`, `SESSION_LOG_PAGE_SIZE`, and
  `MAX_SESSION_LOG_PAGE`

The module encodes `after`, `before`, `limit`, and `decision` in that order and
uses the existing `api` error envelope.

## UI files

- `site/src/lib/components/network-decision-timeline.svelte` — session action
  on each decision row, with an optional host callback.
- `site/src/lib/components/network-session-drilldown.svelte` — loads detail
  and the first log page together, protects against stale responses, and
  appends later pages with `after`.
- `site/src/lib/components/network-session-log-view.svelte` — ascending log
  table, display redaction, authorized workspace/agent links, and
  loading/error/empty states.
- `site/src/routes/(app)/audit/network/+page.svelte` — owns the selected
  session and mounts the drill-down only for the active organization.

## Tests added or extended

- `crates/libredev-server/tests/firewall_pg.rs`: owner/member/auditor scope,
  cross-organization and unknown-id hiding, session detail link authorization,
  ascending cursor pages, exclusive bounds, invalid bounds, empty sessions,
  optional `session_id` filtering, and legacy-row redaction.
- `crates/libredev-server/src/firewall/handlers.rs`: cursor-bound unit tests.
- `site/src/lib/api/firewall-sessions.test.ts`: route/query/error contracts.
- `site/src/lib/components/network-session-log-view.test.ts`: ordering,
  redaction, authorized links, and UI states.
- `site/src/lib/components/network-session-drilldown.test.ts`: container
  loading/wiring smoke contract.
- `site/src/lib/components/network-decision-timeline.test.ts` and
  `site/src/routes/(app)/audit/network/route.test.ts`: drill-down wiring.

## Verification status

- `cargo test -p libredev-client --test client`: **29 passed**.
- `cargo test -p libredev-client --test route_contracts`: **30 passed**.
- Focused site Vitest run (7 files): **49 passed**.
- `npx svelte-check --tsconfig ./tsconfig.json`: **0 errors** on the final
  run; warnings are in pre-existing unrelated files.
- Follow-up formatting pass (2026-12-23): `rustfmt --edition 2024` and
  `rustfmt --edition 2024 --check` passed on `src/firewall/{mod,handlers,policy,store}.rs`
  and `tests/firewall_pg.rs`; formatting only, with routes and assertions
  unchanged.
- `cargo test -p libredev-server --lib firewall`: **9 passed**.
- `cargo test -p libredev-server --test firewall_pg`: **7 passed** after the
  shared tree compiled. The earlier unrelated `github_auth`/`authn`/
  `scheduler` blocker cleared; those files were not edited by this lane.

## Surface-owner handoff (not edited here)

The two new routes are mounted through the already-merged
`firewall::routes()` router, so no `router.rs` change is required. The surface
owner still needs to add the two route operations and the `NetworkSessionDetail`
schema to the OpenAPI inventory/surface DSL, reuse the existing `Decision` and
`DecisionPage` registrations, and perform any generated OpenAPI regeneration
through that owner's normal process. The optional `session_id` query parameter
on the two existing decision routes should be included in that same surface
delta. Do not add these routes to `libredev-client/src/endpoints.rs` as part
of this lane.
